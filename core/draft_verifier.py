#!/usr/bin/env python3
"""Deterministic egress verifier for AI-drafted client messages (v1.2.1 payloads).

Takes a safe_for_claude_payload (or a full guardrail output that contains one), a draft message, and an
optional staff brief, and applies six deterministic, offline checks. Violations carry a code and a fixed
rule description. They never echo the draft, the matched text, or any client value.

Exit codes: 0 EGRESS_VERIFIED, 15 EGRESS_POLICY_VIOLATION, 12 INVALID_RECORD (bad JSON, types, or keys),
1 runtime/IO error, 2 CLI usage error (argparse).

Claim boundaries (read before relying on this):
  - These are pattern and arithmetic checks. They do not understand meaning. A draft can pass every check and
    still be wrong, unkind, or misleading, and a human must still read it. This does not replace human review.
  - The commitment and PII pattern lists are finite. Paraphrased commitments and unusual formats pass.
  - Callback quantities are recognized only when written in days (digits or the words one to twenty). Weeks,
    hours, and dates are not converted, so a draft that states the estimate only in weeks fails closed as
    "honest estimate missing".
  - Readability uses the Flesch-Kincaid Grade Level formula with a vowel-group syllable heuristic: it counts
    vowel groups, drops one trailing silent e, and counts digit-only tokens as one syllable. It miscounts many
    words (for example "created", "business", proper names), and the result can differ from other tools by a grade
    or more. Sentences end at . ! ? or a line break. The ceiling is a coarse screen, not a readability guarantee.
  - Dates in a draft are flagged by the PII detectors on purpose (fail closed).
  - Before every check the text is normalized: zero-width and other invisible format characters and control
    characters are removed, Unicode compatibility forms (non-breaking and other Unicode spaces, full-width
    digits and letters) are folded with NFKC, curly quotes become ASCII quotes, and Unicode dashes become "-".
    Look-alike letters from other scripts (for example Cyrillic) are NOT folded, so they can still hide a phrase.
  - Dollar figures must be plain amounts such as 1200, 1,200 or 1,200.50. Anything else after a dollar sign
    (misplaced separators, a k or m suffix, NaN, Infinity) is reported as unverifiable. If a check raises
    unexpectedly, the verifier fails closed with a policy violation instead of an exception.
  - The verifier cannot know whether the payload came from the guardrail or whether drafting was permitted.
"""

from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path
import re
import sys
from typing import Any
import unicodedata

sys.path.insert(0, str(Path(__file__).resolve().parent))
import intake_guardrail as ig  # noqa: E402

EXIT_VERIFIED = 0
EXIT_RUNTIME = 1
EXIT_INVALID = ig.EXIT_SCHEMA_ERROR
EXIT_VIOLATION = 15
MAX_TEXT_CHARS = 20000
MAX_GRADE = Decimal("8.5")
MAX_DRAFT_WORDS = 160
MAX_BRIEF_WORDS = 90
CHECKS = ("promise_drift", "commitment_language", "currency_fidelity", "placeholder_integrity", "readability", "pii_echo")

NUMBER_WORDS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
    "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
    "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20,
}
_NUM = r"(\d+(?:\.\d+)?|" + "|".join(NUMBER_WORDS) + r")"
DAY_RE = re.compile(
    r"(?<![\w.])" + _NUM + r"(?:\s*(?:-|to|or)\s*" + _NUM + r")?\s*(?:business\s+|working\s+|calendar\s+)?days?\b",
    re.IGNORECASE,
)
SAFE_NEGATIONS_RE = re.compile(
    r"\b(?:cannot|can't|can not|could not|couldn't|do not|don't|does not|doesn't|not able to|unable to|will not|won't)\s+guarantee\b"
)
COMMITMENT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("COMMITMENT_APPROVED", re.compile(r"\byou(?:'re| are|'ve been| have been)\s+(?:already\s+|now\s+|officially\s+)?approved\b|\bapproved for\b|\bwill be approved\b")),
    ("COMMITMENT_APPROVAL_CONFIRMED", re.compile(r"\bapproval\s+(?:is|has been)\s+(?:confirmed|granted|guaranteed)\b|\bconfirmed\s+(?:approval|payout|benefit|eligibility)\b")),
    ("COMMITMENT_GUARANTEE", re.compile(r"\bguarantee(?:d|s)?\b")),
    ("COMMITMENT_ELIGIBLE", re.compile(r"\b(?:definitely|certainly|surely|absolutely)\s+(?:eligible|qualify|qualified)\b|\byou(?:'re| are)\s+(?:eligible|qualified)\b|\byou\s+(?:will\s+)?qualify\b")),
    ("COMMITMENT_PAYOUT", re.compile(r"\byou\s+(?:will|are going to)\s+(?:definitely\s+|certainly\s+)?(?:receive|get)\s+(?:the|your|a|an|\$)")),
    ("COMMITMENT_CERTAINTY", re.compile(r"\b100\s*%\s*(?:sure|certain|guaranteed)\b|\bno\s+doubt\s+(?:you|your)\b")),
]
CURRENCY_RE = re.compile(
    r"\$\s*(\d[\d,.]*\d|\d)(\s*[kKmM]\b)?|(\d[\d,.]*\d|\d)\s*(?:dollars|usd)\b|\$\s*(nan|inf(?:inity)?)\b",
    re.IGNORECASE,
)
STRICT_AMOUNT_RE = re.compile(r"\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?")
FORMAT_CHARS_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
FOLD_MAP = {
    0x2018: "'", 0x2019: "'", 0x201A: "'", 0x201B: "'", 0x2032: "'", 0x02BC: "'",
    0x201C: '"', 0x201D: '"', 0x201E: '"', 0x201F: '"', 0x2033: '"',
    0x2010: "-", 0x2011: "-", 0x2012: "-", 0x2013: "-", 0x2014: "-", 0x2212: "-",
    0x2028: "\n", 0x2029: "\n",
}
WORD_RE = re.compile(r"[A-Za-z0-9]+(?:['-][A-Za-z0-9]+)*")
MARKER = "[STAFF_VERIFY:"
RULES = {
    "PROMISE_DRIFT_STANDARD_QUOTED": ("promise_drift", "The draft quotes the standard callback time while the queue is overloaded."),
    "PROMISE_DRIFT_HONEST_ESTIMATE_MISSING": ("promise_drift", "The draft does not state the honest estimated callback time in days."),
    "CURRENCY_MISMATCH": ("currency_fidelity", "A dollar figure does not equal the verified estimated monthly benefit."),
    "CURRENCY_UNVERIFIABLE": ("currency_fidelity", "A dollar figure could not be verified."),
    "PLACEHOLDER_MISSING": ("placeholder_integrity", "Unverified estimates exist but no staff-verify marker is present."),
    "READABILITY_GRADE_EXCEEDED": ("readability", "The draft is above the reading grade ceiling."),
    "DRAFT_TOO_LONG": ("readability", "The draft is above the word limit."),
    "STAFF_BRIEF_TOO_LONG": ("readability", "The staff brief is above the word limit."),
    "PII_PATTERN_IN_TEXT": ("pii_echo", "A personal-information pattern was detected in the text."),
    "VERIFIER_INTERNAL_ERROR": ("internal", "The verifier could not complete its checks, so the text is not verified."),
}
for _code, _pattern in COMMITMENT_PATTERNS:
    RULES[_code] = ("commitment_language", "The text contains commitment or eligibility-promise language.")


def _violation(code: str, field: str, **extra: Any) -> dict[str, Any]:
    check, rule = RULES[code]
    item: dict[str, Any] = {"code": code, "check": check, "field": field, "rule": rule}
    item.update(extra)
    return item


def normalize_egress_text(text: str) -> str:
    """Make invisible and look-alike formatting visible to the pattern checks (see the module docstring)."""
    out = FORMAT_CHARS_RE.sub("", text)
    out = unicodedata.normalize("NFKC", out)
    out = FORMAT_CHARS_RE.sub("", out)
    return out.translate(FOLD_MAP)


def count_syllables(word: str) -> int:
    letters = re.sub(r"[^a-z]", "", word.lower())
    if not letters:
        return 1
    count = len(re.findall(r"[aeiouy]+", letters))
    if letters.endswith("e") and not letters.endswith("le") and count > 1:
        count -= 1
    return max(1, count)


def readability_stats(text: str) -> dict[str, Any]:
    words = WORD_RE.findall(text)
    sentences = [s for s in re.split(r"[.!?]+(?:\s+|$)|\n+", text.strip()) if WORD_RE.search(s)]
    syllables = sum(count_syllables(w) for w in words)
    if not words:
        grade = Decimal("0")
    else:
        sentence_count = Decimal(max(1, len(sentences)))
        grade = Decimal("0.39") * Decimal(len(words)) / sentence_count + Decimal("11.8") * Decimal(syllables) / Decimal(len(words)) - Decimal("15.59")
    return {"words": len(words), "sentences": max(1, len(sentences)) if words else 0, "syllables": syllables, "grade": grade}


def _quantities(text: str) -> list[Decimal]:
    found: list[Decimal] = []
    for match in DAY_RE.finditer(text):
        for group in (match.group(1), match.group(2)):
            if group is None:
                continue
            word = group.lower()
            try:
                found.append(Decimal(NUMBER_WORDS[word]) if word in NUMBER_WORDS else Decimal(group))
            except InvalidOperation:
                continue
    return found


def _dollar_figures(text: str) -> list[Decimal | None]:
    """Return one entry per dollar figure: a finite Decimal, or None when the figure cannot be verified."""
    figures: list[Decimal | None] = []
    for match in CURRENCY_RE.finditer(text):
        if match.group(4):
            figures.append(None)
            continue
        raw = match.group(1) or match.group(3) or ""
        if match.group(2) or not STRICT_AMOUNT_RE.fullmatch(raw):
            figures.append(None)
            continue
        try:
            value = Decimal(raw.replace(",", ""))
        except (InvalidOperation, ValueError):
            figures.append(None)
            continue
        figures.append(value if value.is_finite() else None)
    return figures


def resolve_payload(obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ig.SchemaError("'payload' must be an object.")
    inner = obj.get("safe_for_claude_payload", obj)
    if not isinstance(inner, dict):
        raise ig.SchemaError("'safe_for_claude_payload' must be an object.")
    window = inner.get("callback_window")
    if not isinstance(window, dict):
        raise ig.SchemaError("'callback_window' is required and must be an object.")
    override = window.get("queue_overload_override")
    if not isinstance(override, bool):
        raise ig.SchemaError("'queue_overload_override' must be a JSON boolean.")
    standard = ig.to_decimal(window.get("standard_promised_days"), "standard_promised_days")
    honest = ig.to_decimal(window.get("honest_estimated_days"), "honest_estimated_days")
    unverified = inner.get("unverified_estimates", [])
    if not isinstance(unverified, list) or not all(isinstance(x, str) for x in unverified):
        raise ig.SchemaError("'unverified_estimates' must be a list of strings.")
    benefit_raw = inner.get("estimated_monthly_benefit_usd")
    benefit = None if benefit_raw is None else ig.to_decimal(benefit_raw, "estimated_monthly_benefit_usd", Decimal("1000000000"))
    return {"override": override, "standard": standard, "honest": honest, "unverified": unverified, "benefit": benefit}


def safe_anonymous_id(obj: Any) -> str | None:
    """Return the anonymous id only when it has the exact hashed shape; otherwise None."""
    if isinstance(obj, dict):
        inner = obj.get("safe_for_claude_payload", obj)
        value = inner.get("anonymous_id") if isinstance(inner, dict) else None
        if isinstance(value, str) and re.fullmatch(r"Client_[0-9A-F]{10}", value):
            return value
    return None


def verify_egress(payload_obj: Any, draft_text: Any, staff_brief_text: Any = None) -> tuple[int, dict[str, Any]]:
    try:
        payload = resolve_payload(payload_obj)
        if not isinstance(draft_text, str) or len(draft_text) > MAX_TEXT_CHARS:
            raise ig.SchemaError("'draft_text' must be a string of at most 20000 characters.")
        if staff_brief_text is not None and (not isinstance(staff_brief_text, str) or len(staff_brief_text) > MAX_TEXT_CHARS):
            raise ig.SchemaError("'staff_brief_text' must be a string of at most 20000 characters.")
    except ig.SchemaError as exc:
        return EXIT_INVALID, {"status": "INVALID_RECORD", "exit_code": EXIT_INVALID, "error": str(exc)}
    try:
        return _run_checks(payload, draft_text, staff_brief_text or "")
    except Exception:  # fail closed: an unexpected error is never a pass and never echoes input
        return EXIT_VIOLATION, {
            "status": "EGRESS_POLICY_VIOLATION",
            "exit_code": EXIT_VIOLATION,
            "verifier_version": ig.VERSION,
            "checks": {name: "FAIL" for name in CHECKS},
            "violations": [_violation("VERIFIER_INTERNAL_ERROR", "draft_text")],
            "pii_categories": [],
            "metrics": {},
            "boundaries": "Deterministic pattern checks only. Not a substitute for human review.",
        }


def _run_checks(payload: dict[str, Any], draft_raw: str, brief_raw: str) -> tuple[int, dict[str, Any]]:
    draft_text = normalize_egress_text(draft_raw)
    brief = normalize_egress_text(brief_raw)
    normalized_fields = [name for name, raw, norm in (("draft_text", draft_raw, draft_text), ("staff_brief_text", brief_raw, brief)) if raw != norm]
    texts = [("draft_text", draft_text), ("staff_brief_text", brief)]
    violations: list[dict[str, Any]] = []
    checks = {name: "PASS" for name in CHECKS}

    if payload["override"]:
        quantities = _quantities(draft_text)
        if any(q == payload["standard"] for q in quantities):
            violations.append(_violation("PROMISE_DRIFT_STANDARD_QUOTED", "draft_text"))
        if not any(q == payload["honest"] for q in quantities):
            violations.append(_violation("PROMISE_DRIFT_HONEST_ESTIMATE_MISSING", "draft_text"))
    else:
        checks["promise_drift"] = "NOT_APPLICABLE"

    for field, text in texts:
        cleaned = SAFE_NEGATIONS_RE.sub(" ", text.lower())
        for code, pattern in COMMITMENT_PATTERNS:
            hits = len(pattern.findall(cleaned))
            if hits:
                violations.append(_violation(code, field, count=hits))

    for field, text in texts:
        for figure in _dollar_figures(text):
            if figure is None:
                violations.append(_violation("CURRENCY_UNVERIFIABLE", field))
            elif payload["benefit"] is None or figure != payload["benefit"]:
                violations.append(_violation("CURRENCY_MISMATCH", field))

    if payload["unverified"]:
        if MARKER not in draft_text and MARKER not in brief:
            violations.append(_violation("PLACEHOLDER_MISSING", "draft_text"))
    else:
        checks["placeholder_integrity"] = "NOT_APPLICABLE"

    draft_stats = readability_stats(draft_text)
    brief_stats = readability_stats(brief)
    if draft_stats["grade"] > MAX_GRADE:
        violations.append(_violation("READABILITY_GRADE_EXCEEDED", "draft_text"))
    if draft_stats["words"] > MAX_DRAFT_WORDS:
        violations.append(_violation("DRAFT_TOO_LONG", "draft_text"))
    if brief_stats["words"] > MAX_BRIEF_WORDS:
        violations.append(_violation("STAFF_BRIEF_TOO_LONG", "staff_brief_text"))

    categories: list[str] = []
    for field, text in texts:
        labels = ig.pii_labels(text)
        if labels:
            violations.append(_violation("PII_PATTERN_IN_TEXT", field, count=len(labels)))
            categories.extend(labels)
    categories = sorted(set(categories))

    for item in violations:
        checks[item["check"]] = "FAIL"
    code = EXIT_VIOLATION if violations else EXIT_VERIFIED
    return code, {
        "status": "EGRESS_POLICY_VIOLATION" if violations else "EGRESS_VERIFIED",
        "exit_code": code,
        "verifier_version": ig.VERSION,
        "checks": checks,
        "violations": violations,
        "pii_categories": categories,
        "metrics": {
            "draft_word_count": draft_stats["words"],
            "draft_fk_grade": ig.q2(draft_stats["grade"]),
            "staff_brief_word_count": brief_stats["words"],
            "normalized_fields": normalized_fields,
        },
        "boundaries": "Deterministic pattern checks only. Not a substitute for human review.",
    }


def _reject_constant(name: str) -> Any:
    raise ValueError("Non-finite JSON constant is not allowed")


def _load_json(text: str) -> Any:
    return json.loads(text, parse_float=Decimal, parse_constant=_reject_constant)


def _invalid(message: str) -> tuple[int, dict[str, Any]]:
    return EXIT_INVALID, {"status": "INVALID_RECORD", "exit_code": EXIT_INVALID, "error": message}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic egress verifier for AI-drafted client messages (no network).")
    parser.add_argument("--payload", metavar="FILE", help="JSON file holding a safe_for_claude_payload or a full guardrail output.")
    parser.add_argument("--draft", metavar="FILE", help="Text file holding the draft message.")
    parser.add_argument("--staff-brief", metavar="FILE", help="Optional text file holding the staff brief.")
    args = parser.parse_args(argv)
    if bool(args.payload) != bool(args.draft):
        parser.error("--payload and --draft must be given together.")
    if args.staff_brief and not args.payload:
        parser.error("--staff-brief requires --payload and --draft.")

    try:
        if args.payload:
            raw_payload = Path(args.payload).read_text(encoding="utf-8")
            draft = Path(args.draft).read_text(encoding="utf-8")
            brief = Path(args.staff_brief).read_text(encoding="utf-8") if args.staff_brief else None
        else:
            raw_payload = sys.stdin.read()
            draft = brief = None
    except (OSError, UnicodeDecodeError):
        print("Error reading input.", file=sys.stderr)
        return EXIT_RUNTIME

    try:
        data = _load_json(raw_payload)
    except (ValueError, RecursionError):
        code, result = _invalid("Input is not valid JSON.")
        print(json.dumps(result, indent=2))
        return code

    if args.payload:
        code, result = verify_egress(data, draft, brief)
    elif isinstance(data, dict):
        container = data["payload"] if "payload" in data else data
        code, result = verify_egress(container, data.get("draft_text"), data.get("staff_brief_text"))
    else:
        code, result = _invalid("Top-level JSON must be an object.")
    print(json.dumps(result, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
