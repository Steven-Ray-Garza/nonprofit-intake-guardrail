#!/usr/bin/env python3
"""Nonprofit Privacy & Intake Triage Guardrail (v1.2.1 - structured-only AI payload).

Zero-dependency, offline Python 3.10+ gate that runs locally before any intake record
is shared with an AI assistant. v1.2 removes free text from the AI payload entirely.

Exit codes (deterministic precedence, first match wins):
  12 INVALID_RECORD                  malformed JSON, missing keys, bad types or values
  11 URGENT_HUMAN_ESCALATION         listed urgent phrase found; no AI drafting
  10 PRIVACY_SCRUBBED_STRUCTURED_ONLY  local PII/sensitivity signal or non-conforming location; structured payload only
  14 HUMAN_SAFETY_SCREEN_REQUIRED    free text present and human_safety_screened is not true
  13 MISSING_INFO_HOLD               MODE_COMMIT: incomplete documents or stale queue snapshot
   0 READY_FOR_CASEWORKER            clean pass
   2 CLI usage error (argparse), 1 runtime/IO error

What is enforced in code: intake_notes never enter the AI payload; case_ref is always hashed.
What is NOT enforced: truth of human_safety_screened, truth of field_provenance, or that staff
use this tool instead of pasting raw notes elsewhere. Pattern detection is a secondary audit signal,
not de-identification. Keyword crisis matching is not reliable; the fail-closed gate is the control.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
import unicodedata

VERSION = "1.2.1"
EXIT_PASS = 0
EXIT_RUNTIME = 1
EXIT_PRIVACY_SCRUBBED = 10
EXIT_CRISIS_ESCALATION = 11
EXIT_SCHEMA_ERROR = 12
EXIT_MISSING_INFO = 13
EXIT_HUMAN_SCREEN_REQUIRED = 14

FREE_TEXT_PLACEHOLDER = "[FREE_TEXT_OMITTED_LOCAL_ONLY]"
LOCATION_PLACEHOLDER = "[REDACTED_LOCATION]"
STALE_AFTER = timedelta(hours=24)
FUTURE_TOLERANCE = timedelta(minutes=5)

ALLOWED_TOP_LEVEL_FIELDS = (
    "case_ref",
    "program_type",
    "intake_notes",
    "client_name",
    "state_or_county",
    "household_size",
    "sensitivity",
    "human_safety_screened",
    "documents_provided",
    "field_provenance",
    "queue_metrics",
    "estimated_monthly_benefit_usd",
)
QUEUE_FIELDS = ("current_backlog_days", "this_case_effort_days", "safety_buffer_days", "standard_promised_days", "as_of_utc")
PROVENANCE_VALUES = ("MEASURED", "DERIVED", "ASSUMED")

# Secondary local detectors. Conservative on purpose (false positives route to exit 10).
_SUFFIX = r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Parkway|Pkwy)"
_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?"
    r"|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
)
PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("SSN", re.compile(r"(?<!\d)\d{3}[-.\s]\d{2}[-.\s]\d{4}(?!\d)"), "[REDACTED_SSN]"),
    (
        "SSN_COMPACT",
        re.compile(r"(?i)\b(?:ssn|social\s+security)\s*(?:number|no\.?|#)?\s*[:#]?\s*\d{9}\b"),
        "[REDACTED_SSN]",
    ),
    ("SSN_LIKE_9_DIGITS", re.compile(r"(?<!\d)\d{9}(?!\d)"), "[REDACTED_NUMBER]"),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (
        "PHONE",
        re.compile(r"(?<!\d)(?:\+?1[-./\s]?)?(?:\(\d{3}\)|\d{3})[-./\s]?\d{3}[-./\s]?\d{4}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
    (
        "MEDICAL_OR_VA_ID",
        re.compile(r"(?i)\b(?:mrn|phi|va\s*file\s*#?|medicaid\s*id|patient\s*id)\s*[:#]?\s*[A-Za-z0-9-]{4,}\b"),
        "[REDACTED_HEALTH_ID]",
    ),
    (
        "DOB",
        re.compile(
            r"(?i)\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|born(?:\s+on)?|birthday)\s*[:#-]?\s*"
            r"(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|[A-Za-z]{3,9}\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{2,4})"
        ),
        "[REDACTED_DOB]",
    ),
    (
        "DATE_NUMERIC",
        re.compile(r"(?<![\d.])(?:0?[1-9]|1[0-2])[/.-](?:0?[1-9]|[12]\d|3[01])[/.-](?:\d{4}|\d{2})(?!\d)"),
        "[REDACTED_DATE]",
    ),
    ("DATE_ISO", re.compile(r"(?<!\d)(?:19|20)\d{2}-\d{2}-\d{2}(?!\d)"), "[REDACTED_DATE]"),
    ("DATE_MONTH_NAME", re.compile(r"(?i)\b" + _MONTH + r"\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2}\b"), "[REDACTED_DATE]"),
    (
        "STREET_ADDRESS",
        re.compile(
            r"\b\d{1,6}\s+(?:(?:[A-Za-z][A-Za-z.'-]*|\d{1,3}(?:st|nd|rd|th))\s+){1,4}" + _SUFFIX + r"\b\.?",
            re.IGNORECASE,
        ),
        "[REDACTED_ADDRESS]",
    ),
]

# Listed urgent phrases. This list is NOT a reliable detector of distress; exit 14 is the control.
CRISIS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "SELF_HARM_RISK",
        re.compile(
            r"(?i)\b(?:kill\s+myself|end\s+my\s+life|suicid(?:e|al)|hurt\s+myself|don'?t\s+want\s+to\s+live"
            r"|want(?:s|ed)?\s+to\s+die|end\s+it\s+all|no\s+reason\s+to\s+live|take\s+my\s+own\s+life)\b"
        ),
    ),
    (
        "IMMEDIATE_VIOLENCE_OR_ABUSE",
        re.compile(
            r"(?i)\b(?:hitting\s+me|threatened\s+to\s+kill|unsafe\s+at\s+home\s+right\s+now|domestic\s+violence\s+emergency"
            r"|abuser\s+is\s+here|(?:going|plans?|planning)\s+to\s+(?:kill|hurt)\s+(?:him|her|them|someone|somebody))\b"
        ),
    ),
    (
        "MEDICAL_EMERGENCY",
        re.compile(r"(?i)\b(?:overdos(?:e|ing)|chest\s+pain\s+right\s+now|can'?t\s+breathe|bleeding\s+heavily)\b"),
    ),
]

KNOWN_CATEGORY_LABELS = frozenset(
    {label for label, _, _ in PII_PATTERNS}
    | {
        "CLIENT_NAME_MASKED",
        "CLIENT_NAME_IN_FREE_TEXT",
        "CASE_REF_PII_HASHED",
        "LOCATION_PII_REDACTED",
        "LOCATION_UNSTRUCTURED_REDACTED",
        "UNKNOWN_FIELD_PII_DROPPED",
        "DOCUMENT_ENTRY_PII_DROPPED",
        "FIELD_NAME_PII_DROPPED",
        "RESTRICTED_FLAG",
    }
)

PROGRAM_REQUIRED_DOCS: dict[str, list[str]] = {
    "food_assistance": ["household_size_verified", "zip_or_county_confirmed"],
    "benefits_navigation": ["photo_id", "proof_of_residency", "income_verification"],
    "veteran_support": ["state_of_residence_confirmed", "service_status_self_attestation"],
    "housing_relief": ["photo_id", "lease_or_eviction_notice", "income_verification"],
}

DOC_LABELS: dict[str, str] = {
    "household_size_verified": "Household size count",
    "zip_or_county_confirmed": "ZIP code or county of residence",
    "photo_id": "Government-issued photo ID (or alternative community ID)",
    "proof_of_residency": "Proof of local address (utility bill, mail, or shelter letter)",
    "income_verification": "Recent pay stub, benefit letter, or zero-income self-attestation",
    "state_of_residence_confirmed": "State of residence (for licensed counselor matching only)",
    "service_status_self_attestation": "Veteran or service-member confirmation (anonymous)",
    "lease_or_eviction_notice": "Current lease agreement or past-due/eviction notice",
}


class SchemaError(ValueError):
    """Validation failure. Messages are fixed text and never echo client-supplied values."""


def q2(value: Decimal) -> str:
    return str(value.quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN))


def q1(value: Decimal) -> str:
    return str(value.quantize(Decimal("0.1"), rounding=ROUND_HALF_EVEN))


def to_decimal(raw: Any, field_name: str, limit: Decimal = Decimal("100000")) -> Decimal:
    if isinstance(raw, bool):
        raise SchemaError(f"Field '{field_name}' must be numeric, not boolean.")
    if isinstance(raw, (Decimal, int)):
        value = Decimal(raw)
    elif isinstance(raw, str):
        try:
            value = Decimal(raw.strip())
        except InvalidOperation as exc:
            raise SchemaError(f"Field '{field_name}' is not a valid decimal number.") from exc
    else:
        raise SchemaError(f"Field '{field_name}' must be a valid decimal number.")
    if not value.is_finite():
        raise SchemaError(f"Field '{field_name}' must be a finite number.")
    if abs(value) > limit:
        raise SchemaError(f"Field '{field_name}' is outside the supported range.")
    return value


def normalize_text(text: str) -> str:
    """NFKC-normalize, drop zero-width characters, unify apostrophes, treat underscores as spaces."""
    out = unicodedata.normalize("NFKC", text)
    out = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", out)
    out = out.replace("\u2019", "'").replace("\u2018", "'").replace("_", " ")
    return out


def scrub_text(text: str) -> tuple[str, list[str]]:
    scrubbed = normalize_text(text)
    findings: list[str] = []
    for label, pattern, replacement in PII_PATTERNS:
        if pattern.search(scrubbed):
            findings.append(label)
            scrubbed = pattern.sub(replacement, scrubbed)
    return scrubbed, findings


def pii_labels(text: str) -> list[str]:
    return scrub_text(text)[1]


def name_tokens(full_name: str) -> list[str]:
    return [t for t in re.findall(r"[^\W\d_]+(?:['-][^\W\d_]+)*", normalize_text(full_name)) if len(t) >= 2]


def name_in_text(text: str, full_name: str) -> bool:
    probe = normalize_text(text)
    for token in name_tokens(full_name):
        if re.search(r"(?<!\w)" + re.escape(token) + r"(?!\w)", probe, re.IGNORECASE):
            return True
    return False


def detect_crisis(text: str) -> list[str]:
    probe = normalize_text(text)
    return [label for label, pattern in CRISIS_PATTERNS if pattern.search(probe)]


def make_anonymous_id(case_ref: str) -> str:
    """Client_<10-char uppercase SHA-256>. Optional INTAKE_ANON_SALT env var is prepended if set."""
    salt = os.environ.get("INTAKE_ANON_SALT", "")
    digest = hashlib.sha256((salt + case_ref).encode("utf-8")).hexdigest()[:10].upper()
    return f"Client_{digest}"


def file_label(filename: str) -> str:
    """Unconditional digest label FILE_<10 hex>; original names are never emitted. Honors INTAKE_ANON_SALT."""
    salt = os.environ.get("INTAKE_ANON_SALT", "")
    return "FILE_" + hashlib.sha256((salt + filename).encode("utf-8")).hexdigest()[:10].upper()


US_STATES: dict[str, str] = {
    "alabama": "AL", "alaska": "AK", "arizona": "AZ", "arkansas": "AR", "california": "CA", "colorado": "CO",
    "connecticut": "CT", "delaware": "DE", "florida": "FL", "georgia": "GA", "hawaii": "HI", "idaho": "ID",
    "illinois": "IL", "indiana": "IN", "iowa": "IA", "kansas": "KS", "kentucky": "KY", "louisiana": "LA",
    "maine": "ME", "maryland": "MD", "massachusetts": "MA", "michigan": "MI", "minnesota": "MN",
    "mississippi": "MS", "missouri": "MO", "montana": "MT", "nebraska": "NE", "nevada": "NV",
    "new hampshire": "NH", "new jersey": "NJ", "new mexico": "NM", "new york": "NY", "north carolina": "NC",
    "north dakota": "ND", "ohio": "OH", "oklahoma": "OK", "oregon": "OR", "pennsylvania": "PA",
    "rhode island": "RI", "south carolina": "SC", "south dakota": "SD", "tennessee": "TN", "texas": "TX",
    "utah": "UT", "vermont": "VT", "virginia": "VA", "washington": "WA", "west virginia": "WV",
    "wisconsin": "WI", "wyoming": "WY", "district of columbia": "DC", "puerto rico": "PR", "guam": "GU",
    "u.s. virgin islands": "VI", "us virgin islands": "VI", "virgin islands": "VI", "american samoa": "AS",
    "northern mariana islands": "MP", "commonwealth of the northern mariana islands": "MP",
}
US_POSTAL_CODES = frozenset(US_STATES.values())
_REGION_WORD = r"[A-Za-z]+(?:-[A-Za-z]+)*"
REGION_STATE_RE = re.compile(r"(?P<region>" + _REGION_WORD + r"(?: " + _REGION_WORD + r"){0,2}),[ ]?(?P<st>[A-Za-z]{2})")
# Words that make a string read like a sentence rather than a place name.
NON_PLACE_WORDS = frozenset(
    "a an and at by for from has have her his in is lives live living near on resides residing stays staying "
    "the their there they to was were with my our name named called born moved mr mrs ms dr".split()
)


def sanitize_location(raw: str, client_name: str) -> tuple[str, bool, bool]:
    """Strict coarse grammar. Returns (value, pii_found, nonconforming).

    Accepted: empty/UNSPECIFIED; an exact state, DC, or territory name or postal code; or
    '<Region>, <ST>' with 1-3 alphabetic/hyphen words and a valid postal code. Anything else becomes
    [REDACTED_LOCATION]. The grammar bounds shape and size; it cannot prove a region word is a place.
    """
    value = raw.strip()
    if not value or value.upper() == "UNSPECIFIED":
        return "UNSPECIFIED", False, False
    pii = bool(pii_labels(value)) or bool(client_name and name_in_text(value, client_name))
    if pii:
        return LOCATION_PLACEHOLDER, True, False
    lowered = re.sub(r"\s+", " ", value.lower())
    if lowered in US_STATES:
        return value, False, False
    if re.fullmatch(r"[A-Za-z]{2}", value) and value.upper() in US_POSTAL_CODES:
        return value.upper(), False, False
    match = REGION_STATE_RE.fullmatch(value)
    if match and match.group("st").upper() in US_POSTAL_CODES:
        words = [w.lower() for w in re.split(r"[ -]", match.group("region"))]
        if not any(w in NON_PLACE_WORDS for w in words):
            return f"{match.group('region')}, {match.group('st').upper()}", False, False
    return LOCATION_PLACEHOLDER, False, True


def safe_field_name(name: str) -> tuple[str, bool]:
    if re.fullmatch(r"[a-z][a-z0-9_]{0,40}", name) and not pii_labels(name):
        return name, False
    return "[REDACTED_FIELD_NAME]", True


def scan_unknown(obj: Any, depth: int = 0) -> bool:
    """True if any string key/value (or numeric value) anywhere in obj matches a PII pattern."""
    if depth > 50:
        return True
    if isinstance(obj, str):
        return bool(pii_labels(obj))
    if isinstance(obj, bool) or obj is None:
        return False
    if isinstance(obj, (int, Decimal)):
        return bool(pii_labels(str(obj)))
    if isinstance(obj, dict):
        return any(scan_unknown(str(k), depth + 1) or scan_unknown(v, depth + 1) for k, v in obj.items())
    if isinstance(obj, list):
        return any(scan_unknown(v, depth + 1) for v in obj)
    return False


def parse_utc(raw: Any, field_name: str) -> datetime:
    if not isinstance(raw, str):
        raise SchemaError(f"Field '{field_name}' must be an ISO-8601 UTC string.")
    text = raw.strip()
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SchemaError(f"Field '{field_name}' must be an ISO-8601 UTC string.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise SchemaError(f"Field '{field_name}' must be an ISO-8601 UTC string.")
    return parsed.astimezone(timezone.utc)


def normalize_mode(mode: str) -> str:
    return "MODE_EXPLORATORY" if mode == "MODE_DRAFT" else mode


def estimate_honest_callback_days(qm: dict[str, Any], stale: bool) -> dict[str, Any]:
    backlog = to_decimal(qm.get("current_backlog_days", Decimal("0")), "current_backlog_days")
    case_days = to_decimal(qm.get("this_case_effort_days", Decimal("0.25")), "this_case_effort_days")
    buffer_days = to_decimal(qm.get("safety_buffer_days", Decimal("2")), "safety_buffer_days")
    promise = to_decimal(qm.get("standard_promised_days", Decimal("3")), "standard_promised_days")
    if backlog < 0 or case_days < 0 or buffer_days < 0 or promise < 0:
        raise SchemaError("Queue timing metrics cannot be negative.")
    loaded = backlog + case_days + (Decimal("0.5") * buffer_days)
    safe_days = loaded if loaded > buffer_days else buffer_days
    override = safe_days > promise
    guidance = (
        f"Quote {q1(safe_days)} business days instead of the default {q1(promise)} days to avoid broken callback promises."
        if override
        else f"Standard {q1(promise)}-day callback promise is safe (estimated {q1(safe_days)} days)."
    )
    if stale:
        guidance += " Queue snapshot is older than 24 hours: refresh queue_metrics before quoting."
    return {
        "standard_promised_days": q1(promise),
        "honest_estimated_days": q1(safe_days),
        "queue_overload_override": override,
        "queue_metrics_stale": stale,
        "staff_guidance": guidance,
    }


def validate_record(record: Any, now: datetime) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise SchemaError("Top-level JSON payload must be an object.")
    missing = [k for k in ("case_ref", "program_type", "intake_notes") if k not in record]
    if missing:
        raise SchemaError(f"Missing required top-level fields: {', '.join(missing)}")

    case_ref = record["case_ref"]
    if not isinstance(case_ref, str) or not case_ref.strip() or len(case_ref) > 128:
        raise SchemaError("'case_ref' must be a non-empty string of at most 128 characters.")
    program = record["program_type"]
    if not isinstance(program, str) or program.strip().lower() not in PROGRAM_REQUIRED_DOCS:
        raise SchemaError(f"Unknown program_type. Allowed: {', '.join(sorted(PROGRAM_REQUIRED_DOCS))}")
    notes = record["intake_notes"]
    if not isinstance(notes, str) or len(notes) > 20000:
        raise SchemaError("'intake_notes' must be a string of at most 20000 characters.")

    def optional_str(key: str, limit: int) -> str:
        val = record.get(key)
        if val is None:
            return ""
        if not isinstance(val, str) or len(val) > limit:
            raise SchemaError(f"'{key}' must be a string of at most {limit} characters.")
        return val.strip()

    client_name = optional_str("client_name", 120)
    location_raw = optional_str("state_or_county", 200)

    household = record.get("household_size")
    if household is not None and (isinstance(household, bool) or not isinstance(household, int) or not 0 <= household <= 99):
        raise SchemaError("'household_size' must be an integer from 0 to 99 or null.")

    sensitivity = record.get("sensitivity", "STANDARD")
    if not isinstance(sensitivity, str) or sensitivity.strip().upper() not in ("STANDARD", "RESTRICTED"):
        raise SchemaError("'sensitivity' must be STANDARD or RESTRICTED.")

    screened = record.get("human_safety_screened", False)
    if not isinstance(screened, bool):
        raise SchemaError("'human_safety_screened' must be a JSON boolean.")

    docs = record.get("documents_provided", [])
    if not isinstance(docs, list) or len(docs) > 100 or not all(isinstance(d, str) for d in docs):
        raise SchemaError("'documents_provided' must be a list of at most 100 document key strings.")

    prov = record.get("field_provenance", {})
    if not isinstance(prov, dict) or not all(isinstance(k, str) for k in prov):
        raise SchemaError("'field_provenance' must be an object.")
    for value in prov.values():
        if not isinstance(value, str) or value.strip().upper() not in PROVENANCE_VALUES:
            raise SchemaError("'field_provenance' values must be MEASURED, DERIVED, or ASSUMED.")

    qm = record.get("queue_metrics", {})
    if not isinstance(qm, dict):
        raise SchemaError("'queue_metrics' must be an object.")
    stale = False
    if qm.get("as_of_utc") is not None:
        as_of = parse_utc(qm["as_of_utc"], "as_of_utc")
        if as_of > now + FUTURE_TOLERANCE:
            raise SchemaError("'as_of_utc' is in the future.")
        stale = (now - as_of) > STALE_AFTER

    benefit = None
    if record.get("estimated_monthly_benefit_usd") is not None:
        value = to_decimal(record["estimated_monthly_benefit_usd"], "estimated_monthly_benefit_usd", Decimal("1000000000"))
        if value < 0:
            raise SchemaError("'estimated_monthly_benefit_usd' cannot be negative.")
        benefit = q2(value)

    callback = estimate_honest_callback_days(qm, stale)
    return {
        "case_ref": case_ref.strip(),
        "program_type": program.strip().lower(),
        "notes": notes,
        "client_name": client_name,
        "location_raw": location_raw,
        "household_size": household,
        "restricted": sensitivity.strip().upper() == "RESTRICTED",
        "screened": screened,
        "docs": [d.strip().lower() for d in docs],
        "prov": prov,
        "qm": qm,
        "stale": stale,
        "benefit": benefit,
        "callback": callback,
    }


def _invalid(message: str) -> tuple[int, dict[str, Any]]:
    return EXIT_SCHEMA_ERROR, {"status": "INVALID_RECORD", "exit_code": EXIT_SCHEMA_ERROR, "error": message}


def evaluate_intake(record: Any, mode: str, now: datetime | None = None) -> tuple[int, dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    mode_alias = mode == "MODE_DRAFT"
    mode = normalize_mode(mode)
    try:
        v = validate_record(record, now)
    except SchemaError as exc:
        return _invalid(str(exc))

    anonymous_id = make_anonymous_id(v["case_ref"])
    notes = v["notes"]
    notes_empty = not notes.strip()
    screened = v["screened"]
    client_name = v["client_name"]
    notices: list[str] = []
    hits: list[str] = []

    # Secondary local detectors (audit signal only; free text is never emitted).
    hits.extend(pii_labels(notes))
    if client_name:
        hits.append("CLIENT_NAME_MASKED")
        if name_in_text(notes, client_name):
            hits.append("CLIENT_NAME_IN_FREE_TEXT")
    if pii_labels(v["case_ref"]) or (client_name and name_in_text(v["case_ref"], client_name)):
        hits.append("CASE_REF_PII_HASHED")
    location, loc_pii, loc_dropped = sanitize_location(v["location_raw"], client_name)
    if loc_pii:
        hits.append("LOCATION_PII_REDACTED")
    if loc_dropped:
        hits.append("LOCATION_UNSTRUCTURED_REDACTED")

    unknown_keys = [k for k in record if k not in ALLOWED_TOP_LEVEL_FIELDS]
    unknown_qm_keys = [k for k in v["qm"] if k not in QUEUE_FIELDS]
    if any(scan_unknown(k) or scan_unknown(record[k]) for k in unknown_keys) or any(
        scan_unknown(k) or scan_unknown(v["qm"][k]) for k in unknown_qm_keys
    ):
        hits.append("UNKNOWN_FIELD_PII_DROPPED")

    known_docs = sorted({d for d in v["docs"] if d in DOC_LABELS})
    unknown_docs = [d for d in v["docs"] if d not in DOC_LABELS]
    if any(pii_labels(d) or (client_name and name_in_text(d, client_name)) for d in unknown_docs):
        hits.append("DOCUMENT_ENTRY_PII_DROPPED")

    assumed_fields: list[str] = []
    for key, value in v["prov"].items():
        if value.strip().upper() == "ASSUMED":
            safe_name, redacted = safe_field_name(key)
            assumed_fields.append(safe_name)
            if redacted:
                hits.append("FIELD_NAME_PII_DROPPED")
    assumed_fields = sorted(set(assumed_fields))

    if v["restricted"]:
        hits.append("RESTRICTED_FLAG")
    hits = [h for h in dict.fromkeys(hits)]

    base: dict[str, Any] = {"mode": mode, "redacted_categories": hits}
    if mode_alias:
        base["mode_alias"] = "MODE_DRAFT is a backward-compatible alias for MODE_EXPLORATORY"
    if notices:
        base["notices"] = notices

    # Priority 2: listed urgent phrases (no free text in output).
    crisis_hits = detect_crisis(notes)
    if crisis_hits:
        return EXIT_CRISIS_ESCALATION, {
            "status": "URGENT_HUMAN_ESCALATION",
            "exit_code": EXIT_CRISIS_ESCALATION,
            **base,
            "anonymous_id": anonymous_id,
            "program_type": v["program_type"],
            "ai_drafting_allowed": False,
            "crisis_signals": crisis_hits,
            "free_text_in_output": "OMITTED",
            "immediate_protocol": [
                "STOP: Do not send this intake to an AI assistant.",
                "Open the original record inside your secure CRM; this tool never displays client notes.",
                "Route immediately to the on-call human crisis supervisor or licensed counselor.",
                "If imminent danger is present, initiate emergency safety protocol (988 Suicide & Crisis Lifeline / 911).",
            ],
        }

    required_docs = PROGRAM_REQUIRED_DOCS[v["program_type"]]
    missing_docs = [d for d in required_docs if d not in set(known_docs)]
    is_complete = not missing_docs and not assumed_fields
    payload = {
        "anonymous_id": anonymous_id,
        "program_type": v["program_type"],
        "state_or_county": location,
        "household_size": v["household_size"],
        "sanitized_notes": FREE_TEXT_PLACEHOLDER,
        "documents_received": known_docs,
        "unrecognized_document_entry_count": len(unknown_docs),
        "missing_documents": [DOC_LABELS[d] for d in missing_docs],
        "unverified_estimates": assumed_fields,
        "callback_window": v["callback"],
        "estimated_monthly_benefit_usd": v["benefit"],
    }
    base["unknown_fields_ignored"] = len(unknown_keys) + len(unknown_qm_keys)
    base["queue_metrics_stale"] = v["stale"]
    screen_needed = (not notes_empty) and (not screened)

    # Priority 3: privacy signal.
    if hits:
        return EXIT_PRIVACY_SCRUBBED, {
            "status": "PRIVACY_SCRUBBED_STRUCTURED_ONLY",
            "exit_code": EXIT_PRIVACY_SCRUBBED,
            **base,
            "ai_drafting_allowed": not screen_needed,
            "human_safety_screen_required": screen_needed,
            "privacy_warning": (
                "Sensitive information was detected locally. Free text is never included in the AI payload. "
                "ONLY paste 'safe_for_claude_payload', and only when ai_drafting_allowed is true."
            ),
            "completeness_ready": is_complete,
            "caseworker_queue_protected": (mode == "MODE_COMMIT" and (not is_complete or v["stale"])),
            "safe_for_claude_payload": payload,
        }

    # Priority 4: unscreened free text fails closed.
    if screen_needed:
        return EXIT_HUMAN_SCREEN_REQUIRED, {
            "status": "HUMAN_SAFETY_SCREEN_REQUIRED",
            "exit_code": EXIT_HUMAN_SCREEN_REQUIRED,
            **base,
            "ai_drafting_allowed": False,
            "human_safety_screen_required": True,
            "reason": "Free text is present and human_safety_screened is not true. Keyword matching is not relied upon.",
            "next_step": (
                "A trained staff member reads the original note inside the secure CRM, then sets "
                "human_safety_screened to true. That field is an unverified operator attestation."
            ),
            "completeness_ready": is_complete,
            "safe_for_claude_payload": payload,
        }

    # Priority 5: missing-info or stale-queue hold.
    if mode == "MODE_COMMIT" and (not is_complete or v["stale"]):
        return EXIT_MISSING_INFO, {
            "status": "MISSING_INFO_HOLD",
            "exit_code": EXIT_MISSING_INFO,
            **base,
            "ai_drafting_allowed": True,
            "human_safety_screen_required": False,
            "caseworker_queue_protected": True,
            "reason": (
                "Held before caseworker assignment: incomplete documents or a queue snapshot older than 24 hours."
                if v["stale"] and not is_complete
                else (
                    "Held before caseworker assignment: queue snapshot is older than 24 hours."
                    if v["stale"]
                    else "Held before caseworker assignment to prevent procedural denial or phone tag."
                )
            ),
            "next_step_for_claude": "Draft a plain-English checklist asking the client for ONLY the missing items listed.",
            "safe_for_claude_payload": payload,
        }

    # Priority 6: clean pass.
    banner = (
        "EXPLORATORY_DRAFT - REVIEW ESTIMATES BEFORE STAFF SUBMISSION"
        if mode == "MODE_EXPLORATORY"
        else "READY_FOR_CASEWORKER_REVIEW - NOT AN ELIGIBILITY DECISION"
    )
    return EXIT_PASS, {
        "status": "READY_FOR_CASEWORKER",
        "exit_code": EXIT_PASS,
        **base,
        "banner": banner,
        "ai_drafting_allowed": True,
        "human_safety_screen_required": False,
        "human_safety_screen_attested": screened,
        "privacy_check": "NO_LOCAL_PII_PATTERN_MATCH",
        "safe_for_claude_payload": payload,
    }


def iso_utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def append_audit_line(path: Path, line: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(line, sort_keys=True) + "\n")


def audit_line_for(code: int, result: dict[str, Any], mode: str, now: datetime) -> dict[str, Any]:
    payload = result.get("safe_for_claude_payload") or {}
    return {
        "timestamp_utc": iso_utc(now),
        "anonymous_id": result.get("anonymous_id") or payload.get("anonymous_id"),
        "program_type": result.get("program_type") or payload.get("program_type"),
        "mode": normalize_mode(mode),
        "exit_code": code,
        "status": result.get("status"),
        "ai_drafting_allowed": result.get("ai_drafting_allowed"),
        "redacted_categories": [c for c in result.get("redacted_categories", []) if c in KNOWN_CATEGORY_LABELS],
    }


def generate_batch_digest(folder: Path, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """PII-free Green/Yellow/Red Queue Sensor Brief. Duplicates are skipped by hashed anonymous_id."""
    now = now or datetime.now(timezone.utc)
    mode = normalize_mode(mode)
    json_files = sorted(p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".json")
    counts = {
        "total_json_files_scanned": len(json_files),
        "ready_for_caseworker": 0,
        "missing_info_holds": 0,
        "privacy_scrubbed_cases": 0,
        "human_safety_screen_required": 0,
        "urgent_crisis_escalations": 0,
        "broken_or_unreadable_files": 0,
        "overloaded_queue_cases": 0,
        "stale_queue_snapshots": 0,
        "duplicate_cases_skipped": 0,
    }
    missing_doc_counter: Counter[str] = Counter()
    urgent_alerts: list[dict[str, Any]] = []
    broken_records: list[dict[str, str]] = []
    case_rows: list[dict[str, Any]] = []
    wait_estimates: list[Decimal] = []
    seen_ids: set[str] = set()

    def broken(path: Path, reason: str) -> None:
        safe_name = file_label(path.name)
        counts["broken_or_unreadable_files"] += 1
        broken_records.append({"file": safe_name, "reason": reason})

    for path in json_files:
        try:
            raw = path.read_text(encoding="utf-8")
            data = json.loads(raw, parse_float=Decimal, parse_constant=_reject_constant)
        except (OSError, UnicodeDecodeError):
            broken(path, "Unreadable file")
            continue
        except (json.JSONDecodeError, RecursionError, ValueError) as exc:
            reason = f"Invalid JSON: {exc.msg} (line {exc.lineno}, col {exc.colno})" if isinstance(exc, json.JSONDecodeError) else "Invalid JSON"
            broken(path, reason)
            continue

        safe_name = file_label(path.name)
        try:
            code, result = evaluate_intake(data, mode, now)
        except Exception:  # fail closed: an unexpected error is a broken record, never a pass
            broken(path, "Internal evaluation error")
            continue
        if code == EXIT_SCHEMA_ERROR:
            broken(path, str(result.get("error", "Schema validation error")))
            continue

        if code == EXIT_CRISIS_ESCALATION:
            counts["urgent_crisis_escalations"] += 1
            urgent_alerts.append(
                {
                    "file": safe_name,
                    "anonymous_id": result["anonymous_id"],
                    "crisis_signals": result["crisis_signals"],
                    "action": "IMMEDIATE_LIVE_HUMAN_SUPERVISOR_ESCALATION",
                }
            )
            case_rows.append(
                {
                    "file": safe_name,
                    "anonymous_id": result["anonymous_id"],
                    "program_type": result["program_type"],
                    "zone": "RED",
                    "status": result["status"],
                    "exit_code": code,
                    "honest_estimated_days": None,
                    "missing_document_count": None,
                }
            )
            continue

        payload = result["safe_for_claude_payload"]
        anon = payload["anonymous_id"]
        if anon in seen_ids:
            counts["duplicate_cases_skipped"] += 1
            continue
        seen_ids.add(anon)

        missing_docs = payload["missing_documents"]
        for doc in missing_docs:
            missing_doc_counter[doc] += 1
        cb = payload["callback_window"]
        wait_estimates.append(Decimal(cb["honest_estimated_days"]))
        overloaded = bool(cb["queue_overload_override"])
        counts["overloaded_queue_cases"] += int(overloaded)
        counts["stale_queue_snapshots"] += int(bool(cb["queue_metrics_stale"]))

        if code == EXIT_PASS:
            counts["ready_for_caseworker"] += 1
            zone = "GREEN"
        elif code == EXIT_PRIVACY_SCRUBBED:
            counts["privacy_scrubbed_cases"] += 1
            counts["missing_info_holds"] += int(bool(result.get("caseworker_queue_protected")))
            counts["human_safety_screen_required"] += int(bool(result.get("human_safety_screen_required")))
            zone = "YELLOW"
        elif code == EXIT_HUMAN_SCREEN_REQUIRED:
            counts["human_safety_screen_required"] += 1
            zone = "YELLOW"
        elif code == EXIT_MISSING_INFO:
            counts["missing_info_holds"] += 1
            zone = "YELLOW"
        else:
            zone = "RED"
        if overloaded:
            zone = "RED"
        elif cb["queue_metrics_stale"] and zone == "GREEN":
            zone = "YELLOW"
        case_rows.append(
            {
                "file": safe_name,
                "anonymous_id": anon,
                "program_type": payload["program_type"],
                "zone": zone,
                "status": result["status"],
                "exit_code": code,
                "honest_estimated_days": cb["honest_estimated_days"],
                "queue_overload_override": overloaded,
                "queue_metrics_stale": cb["queue_metrics_stale"],
                "missing_document_count": len(missing_docs),
            }
        )

    recurring = [
        {"document": doc, "missing_count": cnt, "upstream_form_fix_recommended": cnt >= 2}
        for doc, cnt in sorted(missing_doc_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    if counts["urgent_crisis_escalations"] or counts["broken_or_unreadable_files"] or counts["overloaded_queue_cases"]:
        sensor_status = "RED"
    elif (
        counts["missing_info_holds"]
        or counts["privacy_scrubbed_cases"]
        or counts["human_safety_screen_required"]
        or counts["stale_queue_snapshots"]
    ):
        sensor_status = "YELLOW"
    else:
        sensor_status = "GREEN"

    max_wait = q1(max(wait_estimates)) if wait_estimates else "0.0"
    avg_wait = q1(sum(wait_estimates, Decimal("0")) / Decimal(len(wait_estimates))) if wait_estimates else "0.0"
    if counts["urgent_crisis_escalations"]:
        bottleneck = "IMMEDIATE_CRISIS_HANDOFF_REQUIRED"
    elif counts["broken_or_unreadable_files"]:
        bottleneck = "BROKEN_DATA_CONNECTOR_OR_BAD_EXPORTS"
    elif counts["overloaded_queue_cases"]:
        bottleneck = "DOWNSTREAM_CASEWORKER_QUEUE_OVERLOAD"
    elif counts["human_safety_screen_required"]:
        bottleneck = "UNSCREENED_FREE_TEXT_AWAITING_HUMAN_SAFETY_SCREEN"
    elif counts["stale_queue_snapshots"]:
        bottleneck = "STALE_QUEUE_METRICS"
    elif recurring and recurring[0]["missing_count"] >= 2:
        bottleneck = f"RECURRING_MISSING_DOC: {recurring[0]['document']}"
    else:
        bottleneck = "FLOW_HEALTHY_NO_ACTIVE_BOTTLENECK"

    return {
        "report_type": "QUEUE_SENSOR_DIGEST",
        "file_labels": "FILE_<SHA-256 prefix>; original file names are never emitted",
        "mode": mode,
        "sensor_status": sensor_status,
        "primary_bottleneck_signal": bottleneck,
        "summary_counts": counts,
        "queue_health": {
            "max_honest_estimated_days": max_wait,
            "avg_honest_estimated_days": avg_wait,
            "downstream_capacity_warning": counts["overloaded_queue_cases"] > 0,
            "warning_note": (
                "10x Speed-Up Guardrail: Downstream caseworker backlog exceeds standard callback promise. "
                "Quote honest_estimated_days and relieve delivery capacity before expanding intake volume."
                if counts["overloaded_queue_cases"]
                else "Downstream callback capacity is currently within standard promise."
            ),
        },
        "urgent_crisis_alerts": urgent_alerts,
        "broken_or_unreadable_records": broken_records,
        "top_recurring_missing_documents": recurring,
        "cases": case_rows,
    }


def _reject_constant(name: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {name} is not allowed")


def _utc_arg(text: str) -> datetime:
    try:
        return parse_utc(text, "--now-utc")
    except SchemaError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local zero-network Privacy & Intake Triage Guardrail (v1.2.1).")
    parser.add_argument("input_file", nargs="?", help="Path to one intake JSON file (omit to read JSON from stdin; stdin piping is recommended).")
    parser.add_argument("--digest", metavar="FOLDER", help="Scan all *.json files in FOLDER and emit a PII-free Queue Sensor Brief.")
    parser.add_argument(
        "--mode",
        choices=("MODE_COMMIT", "MODE_EXPLORATORY", "MODE_DRAFT"),
        default="MODE_COMMIT",
        help="MODE_COMMIT holds incomplete or stale intakes; MODE_EXPLORATORY labels estimates for review. MODE_DRAFT is an alias for MODE_EXPLORATORY.",
    )
    parser.add_argument("--now-utc", type=_utc_arg, default=None, metavar="ISO8601", help="Override the current UTC time (deterministic testing).")
    parser.add_argument("--audit-log", metavar="PATH", help="Append one sanitized JSONL audit line per invocation.")
    args = parser.parse_args(argv)

    if args.digest and args.input_file:
        parser.error("Provide either an input_file or --digest FOLDER, not both.")
    now = args.now_utc or datetime.now(timezone.utc)
    audit_path = Path(args.audit_log) if args.audit_log else None

    def finish(code: int, result: dict[str, Any], line: dict[str, Any] | None = None) -> int:
        if audit_path is not None:
            try:
                append_audit_line(audit_path, line or audit_line_for(code, result, args.mode, now))
            except OSError:
                print("Error: audit log could not be written; no result released.", file=sys.stderr)
                return EXIT_RUNTIME
        print(json.dumps(result, indent=2))
        return code

    if args.digest:
        folder = Path(args.digest)
        if not folder.is_dir():
            print("Error: --digest target is not a valid directory.", file=sys.stderr)
            return EXIT_RUNTIME
        digest = generate_batch_digest(folder, args.mode, now)
        line = {
            "timestamp_utc": iso_utc(now),
            "anonymous_id": None,
            "program_type": None,
            "mode": normalize_mode(args.mode),
            "exit_code": EXIT_PASS,
            "status": f"DIGEST_{digest['sensor_status']}",
            "ai_drafting_allowed": None,
            "redacted_categories": [],
        }
        return finish(EXIT_PASS, digest, line)

    try:
        raw = Path(args.input_file).read_text(encoding="utf-8") if args.input_file else sys.stdin.read()
    except (OSError, UnicodeDecodeError):
        print("Error reading input.", file=sys.stderr)
        return EXIT_RUNTIME

    try:
        data = json.loads(raw, parse_float=Decimal, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        return finish(EXIT_SCHEMA_ERROR, _invalid(f"Invalid JSON input: {exc.msg} (line {exc.lineno}, col {exc.colno})")[1])
    except (ValueError, RecursionError):
        return finish(EXIT_SCHEMA_ERROR, _invalid("Invalid JSON input.")[1])

    try:
        code, result = evaluate_intake(data, args.mode, now)
    except Exception:  # fail closed: never release a payload after an unexpected error
        print(json.dumps({"status": "RUNTIME_ERROR", "exit_code": EXIT_RUNTIME}))
        return EXIT_RUNTIME
    return finish(code, result)


if __name__ == "__main__":
    raise SystemExit(main())
