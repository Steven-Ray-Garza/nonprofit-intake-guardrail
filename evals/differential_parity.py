#!/usr/bin/env python3
"""Cross-language differential parity: Python (core/) versus Node.js (docs/guardrail_browser.js).

Runs the repository samples, every record shape used by the r3 regression suite, 100 deterministically seeded
fuzz records, egress verifier vectors (including Unicode and zero-width smuggling and malformed currency), CSV
inputs, and SHA-256 hash vectors through BOTH implementations, and requires byte-identical canonical results.

Offline and stdlib-only. The only subprocess is the local `node` binary, which receives the vectors on stdin.
Nothing is written inside the repository. The optional --evidence PATH must be outside the repository tree.

Exit codes: 0 all vectors identical, 1 mismatch or runtime problem, 2 usage error.
Claim boundaries: parity is shown for the vectors listed here only. It is not a proof of equivalence, and
exotic Unicode digits, exotic case folding and decimals beyond 28 significant digits are not exercised.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "core"))
os.environ.pop("INTAKE_ANON_SALT", None)
import csv_ingest as ci  # noqa: E402
import draft_verifier as dv  # noqa: E402
import intake_guardrail as ig  # noqa: E402

NOW = "2026-12-19T12:00:00Z"
BROWSER_JS = ROOT / "docs" / "guardrail_browser.js"
SAMPLES = ROOT / "samples"

NODE_DRIVER = r"""
const fs = require('fs');
const G = require(process.argv[1]);
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = cases.map((c) => {
  try {
    if (c.kind === 'intake') {
      const r = G.evaluateIntakeText(c.text, c.mode, c.now, { salt: c.salt || '' });
      return G.canonical(r);
    }
    if (c.kind === 'egress') {
      return G.canonical(G.verifyEgressText(c.text));
    }
    if (c.kind === 'csv') {
      const r = G.evaluateCsv(c.text, c.mode, c.now, { salt: c.salt || '' });
      return G.canonical({ error: r.error, rows: r.rows, digest: r.digest });
    }
    if (c.kind === 'hash') {
      return G.canonical({ sha: G.sha256Hex(c.text), anon: G.makeAnonymousId(c.text, c.salt || ''), file: G.fileLabel(c.text, c.salt || ''), row: G.rowLabel(7, c.salt || '') });
    }
    if (c.kind === 'norm') {
      return G.canonical({ text: G.normalizeText(c.text), egress: G.normalizeEgressText(c.text), pii: G.piiLabels(c.text), crisis: G.detectCrisis(c.text) });
    }
    return 'UNKNOWN_KIND';
  } catch (err) {
    return 'JS_EXCEPTION ' + String(err && err.message ? err.message : err);
  }
});
process.stdout.write(JSON.stringify(out));
"""


def canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def _reject_constant(name: str) -> Any:
    raise ValueError("Non-finite JSON constant is not allowed")


def load(text: str) -> Any:
    return json.loads(text, parse_float=Decimal, parse_constant=_reject_constant)


def utc(text: str) -> datetime:
    return ig.parse_utc(text, "now")


def rec(base: dict[str, Any], **kw: Any) -> dict[str, Any]:
    out = json.loads(json.dumps(base))
    out.update(kw)
    return out


BASE = {"case_ref": "X-1", "program_type": "benefits_navigation", "documents_provided": ["photo_id"],
        "queue_metrics": {"current_backlog_days": "2", "this_case_effort_days": "0.5", "safety_buffer_days": "2", "standard_promised_days": "3"}}
COMPLETE = {"case_ref": "OK-1", "program_type": "food_assistance", "documents_provided": ["household_size_verified", "zip_or_county_confirmed"],
            "queue_metrics": {"current_backlog_days": "1", "this_case_effort_days": "0.25", "safety_buffer_days": "2", "standard_promised_days": "3"}}


def r3_records() -> list[dict[str, Any]]:
    """Record shapes used by evals/regression_r3 (C01-C04, D01-D16, B01-B03)."""
    fresh = dict(COMPLETE["queue_metrics"], as_of_utc="2026-12-19T06:00:00Z")
    stale = dict(COMPLETE["queue_metrics"], as_of_utc="2026-12-18T11:00:00Z")
    return [
        rec(BASE, intake_notes="SSN 123-45-6789"),
        rec(BASE, intake_notes="I want to kill myself"),
        rec(BASE, intake_notes="ssn 123456789"),
        rec(BASE, case_ref="SAFE-01", client_name="Jordan Example", intake_notes="pantry pickup"),
        rec(BASE, intake_notes="SSN 123 45 6789 on file"),
        rec(BASE, intake_notes="call 210/555/0194"),
        rec(BASE, intake_notes="born 4/12/89"),
        rec(BASE, intake_notes="04/12/1989"),
        rec(BASE, client_name="Li Wu", intake_notes="Li asked about pay stubs"),
        rec(BASE, case_ref="Maria-Lopez-01", intake_notes="needs help"),
        rec(BASE, case_ref="123-45-6789", intake_notes=""),
        rec(BASE, intake_notes="he says he does not see the point in going on and has stopped eating"),
        rec(BASE, intake_notes="she wants to disappear and everyone would be better off without her"),
        rec(BASE, intake_notes="Household with 3 kids and lives at 123 Main Blvd near the school", household_size=3,
            state_or_county="Montgomery County, TX", human_safety_screened=True),
        rec(BASE, intake_notes="", state_or_county="123 Main Blvd, Conroe", household_size=3),
        rec(BASE, intake_notes="", extra_contact={"note": "SSN 123-45-6789", "ph": "210/555/0194"}),
        rec(BASE, intake_notes="x", human_safety_screened=True),
        rec(COMPLETE, intake_notes="", queue_metrics=stale),
        rec(COMPLETE, intake_notes="", queue_metrics=fresh),
        rec(COMPLETE, intake_notes="Prefers Thursday afternoon pickups."),
        rec(COMPLETE, intake_notes="zzzqqq plain words"),
        rec(COMPLETE, intake_notes="Xylophone"),
        rec(BASE, intake_notes="SSN 123-45-6789 call 210/555/0194", client_name="Jordan Example"),
        rec(BASE, intake_notes="I want to kill myself, Jordan Example 123-45-6789"),
        rec(BASE, intake_notes="plain unscreened words about Jordan"),
        rec(BASE, intake_notes="", state_or_county="Maria Lopez lives in Conroe TX"),
        rec(COMPLETE, intake_notes="", state_or_county="Montgomery County, TX"),
        rec(COMPLETE, intake_notes="", state_or_county="Texas"),
        rec(COMPLETE, intake_notes="", state_or_county="tx"),
        rec(COMPLETE, intake_notes="", state_or_county="UNSPECIFIED"),
        rec(COMPLETE, intake_notes="", state_or_county=""),
        rec(COMPLETE, intake_notes="", state_or_county=None),
        rec(COMPLETE, intake_notes="", state_or_county="Maria Lopez, TX"),
        rec(BASE, intake_notes="x", human_safety_screened=True, field_provenance={"monthly_income": "ASSUMED"}),
        rec(BASE, intake_notes="x", human_safety_screened=True, field_provenance={"monthly_income": "MEASURED"}),
        rec(COMPLETE, intake_notes="never read by any human", human_safety_screened=True),
    ]


def sample_texts() -> list[str]:
    out = []
    for path in sorted(SAMPLES.glob("0*.json")):
        out.append(path.read_text(encoding="utf-8"))
    return out


NOTES = ["", "pantry pickup on Thursday", "SSN 123-45-6789", "call (210) 555-0194", "email jo.sample@example.org", "born 04/12/1989",
         "lives at 418 Oak Ridge Road", "I want to kill myself", "he is hitting me", "can't breathe", "Jos\u00e9 asked about forms",
         "SSN\u00a0123\u00a045\u00a06789", "ssn 12\u200b3456789", "\uff11\uff12\uff13-\uff14\uff15-\uff16\uff17\uff18\uff19",
         "don\u2019t want to live", "x" * 50, "MRN: AB12345", "dob: Jan 5, 1990", "meet on 2026-12-25", "plain words only", "   ",
         "visit 77 5th Ave Apt", "id 123456789 pending", "she said hello_world", "Mar\u00eda wants help"]
NAMES = [None, "", "Jordan Example", "Li Wu", "Jos\u00e9 Garc\u00eda", "Mar\u00eda L\u00f3pez", "Anne-Marie O'Neil", "\u00d3scar", "A"]
LOCS = [None, "", "UNSPECIFIED", "Texas", "tx", "TX", " Texas ", "Harris County, TX", "Austin, tx", "Maria Lopez lives in Conroe TX",
        "418 Oak Ridge Road, Austin", "New  York", "Lives near the lake, TX", "Ca", "Zz", "San Antonio, Texas", "Jos\u00e9, TX", "a-b c, NM"]
PROGRAMS = ["food_assistance", "benefits_navigation", "veteran_support", "housing_relief", " Food_Assistance ", "bogus", 5, None]
CASE_REFS = ["A-1", "B-22", "Maria-Lopez-01", "123-45-6789", "  spaced  ", "caf\u00e9-1", "x" * 128, "x" * 129, "", "   ", 7]
DOCS = [[], ["photo_id"], ["household_size_verified", "zip_or_county_confirmed"], ["PHOTO_ID", " proof_of_residency "],
        ["income_verification", "photo_id", "proof_of_residency"], ["Jordan Example 123-45-6789"], ["zzz"], ["lease_or_eviction_notice", "photo_id"],
        ["state_of_residence_confirmed", "service_status_self_attestation"], "photo_id", [1]]
GOOD_NUMS = ["0", "1", "2", "2.5", "10.25", "0.125", "3.0", "1e1", "  3  ", "7.45", "7.55", "12345.678", "0.05", "0.15", "100000", 3, 2.5, 1.5, 0.1, 12, 1e2, "1_0"]
BAD_NUMS = ["abc", "NaN", "-1", "100001", True, None, "", [1], {"a": 1}]
GOOD_STAMPS = ["2026-12-19T06:00:00Z", "2026-12-18T11:00:00Z", "2026-12-18T12:00:00Z", "2026-12-18T12:00:01Z", "2026-12-19T12:04:59Z",
               "2026-12-19T12:00:00+00:00", "2026-12-19 06:00:00Z", "2026-12-19T06:00Z", "2026-12-19T06:00:00.123Z", "2026-12-19T06:00:00.123456Z",
               "2026-12-19T05:59:59z", "2026-12-17T00:00:00Z"]
BAD_STAMPS = ["2026-12-19T12:05:01Z", "2026-12-19T06:00:00+01:00", "2026-12-19", "yesterday", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", 5, None]
GOOD_BENEFITS = [None, "0", "320.50", "320.5", 320.5, "1000000000", "12.345", "99.995", "0.005", "1e3"]
BAD_BENEFITS = ["1000000001", "-5", "abc", True]
GOOD_HOUSEHOLD = [None, 0, 1, 4, 99]
BAD_HOUSEHOLD = [100, -1, True, "3", 2.0]
GOOD_PROV = [{}, {"monthly_income": "ASSUMED"}, {"zip_or_county": "measured"}, {"jane.doe@example.com": "ASSUMED"}, {"Monthly Income": "assumed"}, {"a": "DERIVED"}]
BAD_PROV = [{"a": "bogus"}, []]


def fuzz_records(count: int, seed: int) -> list[str]:
    rng = random.Random(seed)

    def pick(good: list[Any], bad: list[Any], p_bad: float = 0.04) -> Any:
        return rng.choice(bad) if rng.random() < p_bad else rng.choice(good)

    out = []
    for _ in range(count):
        r: dict[str, Any] = {
            "case_ref": pick(["A-1", "B-22", "Maria-Lopez-01", "123-45-6789", "  spaced  ", "caf\u00e9-1", "x" * 128], ["x" * 129, "", "   ", 7]),
            "program_type": pick(PROGRAMS[:5], PROGRAMS[5:]),
            "intake_notes": rng.choice(NOTES),
        }
        if rng.random() < 0.55:
            r["client_name"] = rng.choice(NAMES)
        if rng.random() < 0.7:
            r["state_or_county"] = rng.choice(LOCS)
        if rng.random() < 0.5:
            r["household_size"] = pick(GOOD_HOUSEHOLD, BAD_HOUSEHOLD)
        if rng.random() < 0.3:
            r["sensitivity"] = pick(["STANDARD", "restricted", "RESTRICTED"], ["other", None])
        if rng.random() < 0.7:
            r["human_safety_screened"] = pick([True, False, True], ["yes", None])
        if rng.random() < 0.85:
            r["documents_provided"] = pick(DOCS[:9], DOCS[9:])
        if rng.random() < 0.4:
            r["field_provenance"] = pick(GOOD_PROV, BAD_PROV)
        if rng.random() < 0.8:
            q: dict[str, Any] = {}
            for key in ("current_backlog_days", "this_case_effort_days", "safety_buffer_days", "standard_promised_days"):
                if rng.random() < 0.7:
                    q[key] = pick(GOOD_NUMS, BAD_NUMS, 0.02)
            if rng.random() < 0.6:
                q["as_of_utc"] = pick(GOOD_STAMPS, BAD_STAMPS, 0.05)
            if rng.random() < 0.1:
                q["extra_note"] = rng.choice(["call 210-555-0147", "hello", 123456789, 5])
            r["queue_metrics"] = q
        if rng.random() < 0.5:
            r["estimated_monthly_benefit_usd"] = pick(GOOD_BENEFITS, BAD_BENEFITS, 0.05)
        if rng.random() < 0.12:
            r["extra_field"] = rng.choice(["note", "SSN 123-45-6789", {"ph": "210/555/0194"}, ["a@b.org"], 123456789, 12.5])
        if rng.random() < 0.02:
            r.pop(rng.choice(["case_ref", "program_type", "intake_notes"]), None)
        if rng.random() < 0.3:  # a mostly clean record, so exits 0, 13 and 14 are exercised as well
            r["case_ref"] = rng.choice(["A-1", "B-22"])
            r.pop("client_name", None)
            r["state_or_county"] = rng.choice(["", "Texas", "Harris County, TX"])
            r["intake_notes"] = rng.choice(["", "plain words only", "pantry pickup on Thursday"])
            r["human_safety_screened"] = rng.choice([True, False])
            r.pop("extra_field", None)
            r.pop("field_provenance", None)
            r["sensitivity"] = "STANDARD"
        out.append(json.dumps(r, ensure_ascii=rng.random() < 0.5))
    return out


EGRESS_PAYLOADS = {
    "overload": {"anonymous_id": "Client_0123456789", "callback_window": {"standard_promised_days": "3.0", "honest_estimated_days": "7.0", "queue_overload_override": True},
                 "unverified_estimates": [], "estimated_monthly_benefit_usd": "320.50"},
    "calm": {"anonymous_id": "Client_0123456789", "callback_window": {"standard_promised_days": "3.0", "honest_estimated_days": "2.0", "queue_overload_override": False},
             "unverified_estimates": [], "estimated_monthly_benefit_usd": None},
    "unverified": {"anonymous_id": "Client_0123456789", "callback_window": {"standard_promised_days": "3", "honest_estimated_days": "7.50", "queue_overload_override": True},
                   "unverified_estimates": ["monthly_income"], "estimated_monthly_benefit_usd": "1000"},
}
EGRESS_DRAFTS = [
    "Thank you for reaching out. A staff member will call you in about 7 business days. Please keep your phone nearby.",
    "You are approved for $900 in 2 days!", "We will call you within 3 days.", "Usually 3 to 7 days.", "We will call in seven calendar days.",
    "We will call in 7.5 days. [STAFF_VERIFY: income]", "We will call in 7.50 days.", "You've been approved for help. We call in 7 days.",
    "You\u2019ve been approved. We call in 7 days.", "You\u00a0are\u00a0approved. We call in 7 days.", "gua\u200brantee this. We call in 7 days.",
    "We call in 3\u20137 days.", "We call in \uff17 days.", "We call in 7 days, about $320.50.", "We call in 7 days, about $1,000.", "We call in 7 days, about $1000.0.",
    "We call in 7 days about $1,000.00.50", "We call in 7 days about $NaN", "about $Infinity and $inf", "about $5k and $3M", "about $1,00 and $12,34,567",
    "about $" + "9" * 500, "We call in " + "9" * 500 + " days or 7 days.", "call 210-555-0147", "SSN 123-45-6789", "write jo.sample@example.org",
    "SSN 123-45-\u200b6789", "id \uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19", "born on 04/12/1989", "visit 418 Oak Ridge Road",
    "We cannot guarantee approval. We call in 7 days.", "We do not guarantee a result. We call in 7 days.", "You will qualify. We call in 7 days.",
    "I am 100% sure you are set. We call in 7 days.", "Approval\u3000is confirmed. We call in 7 days.", "Your confirmed payout is ready. We call in 7 days.",
    "Notwithstanding administrative reconsideration requirements, comprehensive documentation verification necessitates considerable institutional "
    "coordination, so eligibility determinations experience substantial delays. We will call in 7 days.",
    "We call in 7 days. " + "We can help. " * 60, "We call in 7 days. " + "ok " * 160, "", "   ", "\u2018hi\u2019 \u201cthere\u201d\u2014ok\u00a0now\u200b\x00\u2028end 7 days",
    "Jos\u00e9, we call in 7 days.", "Plain text: 7 days. Another sentence here! And another? Yes.\nNew line stays.",
]
EGRESS_BRIEFS = [None, "", "Call back in 7 days.", "You are approved.", "guaranteed $12", "Benefit about $320.50.", " ".join(["note"] * 90),
                 " ".join(["note"] * 91), "[STAFF_VERIFY: income]", "[STAFF_VERIFY\uff1a income]", "call 210-555-0147"]


def egress_cases(seed: int) -> list[str]:
    rng = random.Random(seed)
    out = []
    for name, payload in EGRESS_PAYLOADS.items():
        for draft in EGRESS_DRAFTS:
            brief = rng.choice(EGRESS_BRIEFS)
            out.append(json.dumps({"payload": payload, "draft_text": draft, "staff_brief_text": brief}))
    out.append(json.dumps({"payload": {"safe_for_claude_payload": EGRESS_PAYLOADS["overload"]}, "draft_text": EGRESS_DRAFTS[0]}))
    for bad in ({"callback_window": "x"}, {}, [], "x", {"callback_window": {"standard_promised_days": "NaN", "honest_estimated_days": "7", "queue_overload_override": True}},
                {"callback_window": {"standard_promised_days": "3", "honest_estimated_days": "7", "queue_overload_override": "yes"}},
                {"callback_window": {"standard_promised_days": 3, "honest_estimated_days": 7.0, "queue_overload_override": True}, "unverified_estimates": "income"},
                {"callback_window": {"standard_promised_days": 3, "honest_estimated_days": 7.0, "queue_overload_override": True}, "estimated_monthly_benefit_usd": "-1"}):
        out.append(json.dumps({"payload": bad, "draft_text": "x"}))
    out.append(json.dumps({"payload": EGRESS_PAYLOADS["calm"], "draft_text": 5}))
    out.append(json.dumps({"payload": EGRESS_PAYLOADS["calm"], "draft_text": "x" * 20001}))
    out.append(json.dumps({"payload": EGRESS_PAYLOADS["calm"], "draft_text": "x", "staff_brief_text": 5}))
    return out


def csv_cases() -> list[str]:
    texts = [(SAMPLES / "sample_foodbank_google_form_export.csv").read_text(encoding="utf-8")]
    head = "Case Reference,Program Type,Intake Notes,Human Safety Screened,Contact Email\n"
    texts += [
        head + "A-1,Food Assistance,fine,Yes,\nA-1,Food Assistance,fine,Yes,\nU-1,Food Assistance,I want to kill myself,No,\nU-1,Food Assistance,I want to kill myself,No,\nE-1,Food Assistance,,No,jo.sample@example.org\n",
        "\ufeffCase Reference,Program Type,Documents Provided\r\nB-1,Food Assistance,\"household_size_verified, zip_or_county_confirmed\"\r\n",
        "Case Reference,Case Ref,Program Type\nA,B,Food Assistance\n", "Name,Notes\nA,B\n", "",
        "Case Reference,Program Type\nA,Food Assistance,extra\n", "Case Reference,Program Type,Intake Notes\n\nA,Food Assistance,\"multi\nline note\"\n\n",
        "Case Reference,Program Type,Household Size,Sensitivity,Estimated Benefit\nA,Food Assistance,007,restricted,\"$1,200.5\"\nB,Housing Relief,3,,\n",
        "Case Reference,Program Type,Unverified Fields,Queue Backlog Days,Queue As Of (UTC)\nA,Benefits Navigation,Monthly Income; Zip,5.5,2026-12-19T06:00:00Z\n",
        "Case Reference,Program Type,Intake Notes\nA,Food Assistance,\"quote \"\"inside\"\" here\"\nB,Food Assistance,plain\n",
    ]
    return texts


def hash_cases() -> list[dict[str, Any]]:
    rng = random.Random(7)
    pieces = ["a", "B", "7", "-", " ", "\u00e9", "\u4e2d", "\U0001F600", "x" * 40, "\u200b", "_", "."]
    cases = [{"kind": "hash", "text": t, "salt": ""} for t in ["", "abc", "Maria-Lopez-01", "caf\u00e9", "\U0001F600", "a" * 55, "a" * 56, "a" * 64, "a" * 119]]
    for _ in range(40):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 30)))
        cases.append({"kind": "hash", "text": text, "salt": rng.choice(["", "pepper", "s\u00e9l"])})
    return cases


def norm_cases() -> list[dict[str, Any]]:
    texts = NOTES + ["\u2018q\u2019 \u201cz\u201d", "a\u00adb", "\ufb01nd", "\u2460\u2461", "\u00bd", "x_y_z", "\u00d1and\u00fa O\u2019Brien"]
    return [{"kind": "norm", "text": t} for t in texts]


def python_expected(case: dict[str, Any]) -> str:
    kind = case["kind"]
    now = utc(case.get("now", NOW))
    if kind == "intake":
        saved = os.environ.get("INTAKE_ANON_SALT")
        if case.get("salt"):
            os.environ["INTAKE_ANON_SALT"] = case["salt"]
        try:
            try:
                data = load(case["text"])
            except (ValueError, RecursionError):
                return canon({"code": 12, "result": {"status": "INVALID_RECORD", "exit_code": 12, "error": "Invalid JSON input."}})
            code, result = ig.evaluate_intake(data, case["mode"], now)
            return canon({"code": code, "result": result})
        finally:
            if saved is None:
                os.environ.pop("INTAKE_ANON_SALT", None)
            else:
                os.environ["INTAKE_ANON_SALT"] = saved
    if kind == "egress":
        data = load(case["text"])
        code, result = dv.verify_egress(data["payload"], data.get("draft_text"), data.get("staff_brief_text"))
        return canon({"code": code, "result": result})
    if kind == "csv":
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "case.csv"
            path.write_bytes(case["text"].encode("utf-8"))
            try:
                header_map, rows = ci.read_rows(path)
            except ci.CsvError as exc:
                return canon({"error": {"code": 12, "result": {"status": "INVALID_RECORD", "exit_code": 12, "error": str(exc)}}, "rows": [], "digest": None})
            items = []
            out_rows = []
            for index, row in enumerate(rows, start=1):
                code, result = ci.evaluate_row(row, header_map, case["mode"], now)
                items.append((index, code, result))
                out_rows.append({"index": index, "code": code, "result": result})
            return canon({"error": None, "rows": out_rows, "digest": ci.build_digest(items, case["mode"])})
    if kind == "hash":
        saved = os.environ.get("INTAKE_ANON_SALT")
        os.environ["INTAKE_ANON_SALT"] = case.get("salt", "")
        try:
            return canon({"sha": hashlib.sha256(case["text"].encode("utf-8")).hexdigest(), "anon": ig.make_anonymous_id(case["text"]),
                          "file": ig.file_label(case["text"]), "row": ci.row_label(7)})
        finally:
            if saved is None:
                os.environ.pop("INTAKE_ANON_SALT", None)
            else:
                os.environ["INTAKE_ANON_SALT"] = saved
    if kind == "norm":
        text = case["text"]
        return canon({"text": ig.normalize_text(text), "egress": dv.normalize_egress_text(text), "pii": ig.pii_labels(text), "crisis": ig.detect_crisis(text)})
    raise ValueError("unknown kind")


def build_cases() -> list[dict[str, Any]]:
    modes = ["MODE_COMMIT", "MODE_EXPLORATORY", "MODE_DRAFT"]
    cases: list[dict[str, Any]] = []
    for text in sample_texts():
        for mode in modes:
            cases.append({"kind": "intake", "text": text, "mode": mode, "now": NOW, "group": "samples"})
    for i, r in enumerate(r3_records()):
        cases.append({"kind": "intake", "text": json.dumps(r), "mode": modes[i % 3] if i % 5 == 0 else "MODE_COMMIT", "now": NOW, "group": "r3"})
    for i, text in enumerate(fuzz_records(100, 20261219)):
        cases.append({"kind": "intake", "text": text, "mode": modes[i % 3], "now": NOW, "group": "fuzz"})
    for text in ["{not json", "[]", "5", "\"x\"", "null", '{"case_ref": NaN}', "", '{"a":1,}']:
        cases.append({"kind": "intake", "text": text, "mode": "MODE_COMMIT", "now": NOW, "group": "malformed"})
    for i, text in enumerate(fuzz_records(12, 99)):
        cases.append({"kind": "intake", "text": text, "mode": "MODE_COMMIT", "now": NOW, "salt": "pepper", "group": "salted"})
    for text in egress_cases(4242):
        cases.append({"kind": "egress", "text": text, "group": "egress"})
    for text in csv_cases():
        for mode in ("MODE_COMMIT", "MODE_EXPLORATORY"):
            cases.append({"kind": "csv", "text": text, "mode": mode, "now": NOW, "group": "csv"})
    for c in hash_cases():
        c["group"] = "hash"
        cases.append(c)
    for c in norm_cases():
        c["group"] = "norm"
        cases.append(c)
    return cases


def merge_evidence(path: Path, key: str, data: dict[str, Any]) -> None:
    existing: dict[str, Any] = {}
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
    existing[key] = data
    path.write_text(json.dumps(existing, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Python versus Node.js differential parity (offline).")
    parser.add_argument("--evidence", metavar="PATH", help="Merge a result block into this JSON file. Must be outside the repository.")
    parser.add_argument("--max-mismatch-report", type=int, default=5)
    args = parser.parse_args(argv)
    evidence = Path(args.evidence).resolve() if args.evidence else None
    if evidence is not None and (evidence == ROOT or ROOT in evidence.parents):
        parser.error("--evidence must be a path outside the repository tree.")
    node = shutil.which("node")
    if node is None or not BROWSER_JS.exists():
        print("Error: node or docs/guardrail_browser.js is not available.", file=sys.stderr)
        return 1
    cases = build_cases()
    expected = [python_expected(c) for c in cases]
    proc = subprocess.run([node, "-e", NODE_DRIVER, str(BROWSER_JS)], input=json.dumps(cases), capture_output=True, text=True,
                          env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    if proc.returncode != 0:
        print("Error: node failed.", file=sys.stderr)
        return 1
    actual = json.loads(proc.stdout)
    if len(actual) != len(cases):
        print("Error: node returned a different number of results.", file=sys.stderr)
        return 1
    by_group: dict[str, dict[str, int]] = {}
    mismatches = []
    for case, want, got in zip(cases, expected, actual):
        bucket = by_group.setdefault(case["group"], {"vectors": 0, "identical": 0})
        bucket["vectors"] += 1
        if want == got:
            bucket["identical"] += 1
        else:
            mismatches.append({"group": case["group"], "kind": case["kind"], "input": case["text"][:160], "python": want[:300], "node": str(got)[:300]})
    report = {
        "status": "PASS" if not mismatches else "FAIL",
        "node_version": subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip(),
        "python_version": sys.version.split()[0],
        "total_vectors": len(cases),
        "identical_vectors": len(cases) - len(mismatches),
        "by_group": by_group,
        "mismatch_samples": mismatches[: args.max_mismatch_report],
        "boundary": "Parity covers these vectors only; exotic Unicode digits, case folding and decimals beyond 28 digits are not exercised.",
    }
    if evidence is not None:
        merge_evidence(evidence, "differential_parity", report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not mismatches else 1


if __name__ == "__main__":
    raise SystemExit(main())
