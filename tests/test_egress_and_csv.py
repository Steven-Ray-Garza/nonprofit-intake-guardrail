#!/usr/bin/env python3
"""Tests for core/draft_verifier.py, the verify_draft_egress MCP tool, and core/csv_ingest.py.

Synthetic data only. Passing these tests is not evidence of real-client safety, compatibility with real Google
Forms or Salesforce exports, or the quality of any AI draft."""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "core" / "draft_verifier.py"
CSV_TOOL = ROOT / "core" / "csv_ingest.py"
SAMPLE_CSV = ROOT / "samples" / "sample_foodbank_google_form_export.csv"
EVAL_SCAFFOLD = ROOT / "evals" / "claude_output_eval.md"
NOW = "2026-12-19T12:00:00Z"
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
os.environ.pop("INTAKE_ANON_SALT", None)
import csv_ingest as ci  # noqa: E402
import draft_verifier as dv  # noqa: E402
import safety_check as sc  # noqa: E402
from test_mcp_server import Client  # noqa: E402

PAYLOAD = {
    "anonymous_id": "Client_0123456789",
    "callback_window": {"standard_promised_days": "3.0", "honest_estimated_days": "7.0", "queue_overload_override": True},
    "unverified_estimates": [],
    "estimated_monthly_benefit_usd": "320.50",
}
CALM = {
    "anonymous_id": "Client_0123456789",
    "callback_window": {"standard_promised_days": "3.0", "honest_estimated_days": "2.0", "queue_overload_override": False},
    "unverified_estimates": [],
    "estimated_monthly_benefit_usd": None,
}
GOOD_DRAFT = "Thank you for reaching out. A staff member will call you in about 7 business days. Please keep your phone nearby."


def payload(**changes):
    d = json.loads(json.dumps(PAYLOAD))
    d.update(changes)
    return d


def verify_cli(obj=None, stdin_text=None, args=()):
    text = stdin_text if stdin_text is not None else json.dumps(obj)
    proc = subprocess.run([sys.executable, str(VERIFIER), *args], input=text, capture_output=True, text=True,
                          env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        data = {}
    return proc.returncode, data, proc.stdout


def codes(result):
    return [v["code"] for v in result["violations"]]


class TestVerifierCli(unittest.TestCase):
    def test_00_pass_via_stdin_and_exit_0(self):
        rc, data, _ = verify_cli({"payload": PAYLOAD, "draft_text": GOOD_DRAFT, "staff_brief_text": "Call back in 7 days."})
        self.assertEqual((rc, data["status"], data["violations"]), (0, "EGRESS_VERIFIED", []))
        self.assertEqual(set(data["checks"]), set(dv.CHECKS))
        self.assertEqual(data["checks"]["placeholder_integrity"], "NOT_APPLICABLE")

    def test_01_accepts_full_guardrail_output_and_top_level_forms(self):
        full = {"status": "READY_FOR_CASEWORKER", "exit_code": 0, "safe_for_claude_payload": PAYLOAD}
        for obj in ({"payload": full, "draft_text": GOOD_DRAFT}, {"safe_for_claude_payload": PAYLOAD, "draft_text": GOOD_DRAFT},
                    dict(full, draft_text=GOOD_DRAFT), dict(PAYLOAD, draft_text=GOOD_DRAFT)):
            self.assertEqual(verify_cli(obj)[0], 0)

    def test_02_file_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            p, d, b = Path(tmp) / "p.json", Path(tmp) / "d.txt", Path(tmp) / "b.txt"
            p.write_text(json.dumps(PAYLOAD))
            d.write_text(GOOD_DRAFT)
            b.write_text("Short brief.")
            proc = subprocess.run([sys.executable, str(VERIFIER), "--payload", str(p), "--draft", str(d), "--staff-brief", str(b)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(json.loads(proc.stdout)["status"], "EGRESS_VERIFIED")
            bad = subprocess.run([sys.executable, str(VERIFIER), "--payload", str(p)], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2)
            missing = subprocess.run([sys.executable, str(VERIFIER), "--payload", str(Path(tmp) / "nope.json"), "--draft", str(d)], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 1)

    def test_03_invalid_inputs_exit_12_without_echo(self):
        secret = "Jordan-Example-123-45-6789"
        cases = [
            ("{not json " + secret, None),
            ("[]", None),
            (json.dumps({"payload": PAYLOAD}), None),
            (json.dumps({"payload": PAYLOAD, "draft_text": 5}), None),
            (json.dumps({"payload": PAYLOAD, "draft_text": "x", "staff_brief_text": 5}), None),
            (json.dumps({"payload": {"callback_window": "x"}, "draft_text": secret}), None),
            (json.dumps({"payload": payload(callback_window={"standard_promised_days": "3", "honest_estimated_days": "7", "queue_overload_override": "yes"}), "draft_text": secret}), None),
            (json.dumps({"payload": payload(callback_window={"standard_promised_days": "NaN", "honest_estimated_days": "7", "queue_overload_override": True}), "draft_text": "x"}), None),
            (json.dumps({"payload": payload(unverified_estimates="income"), "draft_text": "x"}), None),
            (json.dumps({"payload": PAYLOAD, "draft_text": "x" * 20001}), None),
            ('{"payload": {"callback_window": {"standard_promised_days": NaN}}, "draft_text": "x"}', None),
        ]
        for text, _ in cases:
            rc, data, out = verify_cli(stdin_text=text)
            self.assertEqual((rc, data.get("status")), (12, "INVALID_RECORD"), text[:60])
            self.assertNotIn("Jordan", out)
            self.assertNotIn("123-45-6789", out)

    def test_04_output_is_deterministic(self):
        obj = {"payload": PAYLOAD, "draft_text": "You are approved for $999. Call 210-555-0147."}
        self.assertEqual(verify_cli(obj)[2], verify_cli(obj)[2])


class TestVerifierChecks(unittest.TestCase):
    def check(self, draft, brief=None, pl=None):
        return dv.verify_egress(PAYLOAD if pl is None else pl, draft, brief)

    def test_00_promise_drift(self):
        for draft in ("We will call you within 3 days.", "We will call you in about three business days or 7 days.",
                      "Usually 3 to 7 days.", "Expect a call in 3.0 working days, maybe 7 days."):
            rc, r = self.check(draft)
            self.assertEqual(rc, 15, draft)
            self.assertIn("PROMISE_DRIFT_STANDARD_QUOTED", codes(r), draft)
        rc, r = self.check("We will call you soon.")
        self.assertEqual(codes(r), ["PROMISE_DRIFT_HONEST_ESTIMATE_MISSING"])
        for draft in ("We will call in about 7 days.", "We will call in 7.0 business days.", "We will call in seven calendar days."):
            self.assertEqual(self.check(draft)[0], 0, draft)
        rc, r = self.check("We will call you in 3 days.", pl=CALM)
        self.assertEqual((rc, r["checks"]["promise_drift"]), (0, "NOT_APPLICABLE"))

    def test_01_decimal_matching_is_numeric(self):
        pl = payload(callback_window={"standard_promised_days": "3", "honest_estimated_days": "7", "queue_overload_override": True})
        self.assertEqual(self.check("We will call in 7.0 days.", pl=pl)[0], 0)
        pl = payload(callback_window={"standard_promised_days": "3.0", "honest_estimated_days": "7.50", "queue_overload_override": True})
        self.assertEqual(self.check("We will call in 7.5 days.", pl=pl)[0], 0)
        self.assertEqual(self.check("We will call in 3 days.", pl=pl)[0], 15)

    def test_02_commitment_language(self):
        phrases = ["You are approved.", "You've been approved for help.", "This is guaranteed.", "We guarantee a call.", "You are definitely eligible.",
                   "You will qualify.", "Your confirmed payout is ready.", "Approval is confirmed.", "You will receive the benefit.",
                   "I am 100% sure you are set.", "YOU ARE APPROVED"]
        for phrase in phrases:
            draft = "We will call in 7 days. " + phrase
            rc, r = self.check(draft)
            self.assertEqual(rc, 15, phrase)
            self.assertIn("commitment_language", {v["check"] for v in r["violations"]}, phrase)
            rc, r = self.check(GOOD_DRAFT, brief=phrase)
            self.assertEqual(r["violations"][0]["field"], "staff_brief_text", phrase)
        for safe in ("We cannot guarantee approval.", "We do not guarantee a result.", "You are not approved yet; staff will review."):
            self.assertEqual(self.check("We will call in 7 days. " + safe)[0], 0, safe)

    def test_03_currency_fidelity(self):
        for ok in ("about $320.50", "about $320.5", "about $ 320.50", "about 320.50 dollars"):
            self.assertEqual(self.check("We will call in 7 days, " + ok + ".")[0], 0, ok)
        for bad in ("$1,200", "$32", "500 dollars", "$2k", "$320.51"):
            rc, r = self.check("We will call in 7 days, about " + bad + ".")
            self.assertEqual(rc, 15, bad)
            self.assertTrue({"CURRENCY_MISMATCH", "CURRENCY_UNVERIFIABLE"} & set(codes(r)), bad)
        rc, r = self.check(GOOD_DRAFT, brief="Benefit about $12.")
        self.assertEqual(r["violations"][0]["field"], "staff_brief_text")
        rc, r = self.check("We will call in 2 days, about $320.50.", pl=CALM)
        self.assertEqual(codes(r), ["CURRENCY_MISMATCH"])
        self.assertEqual(self.check("We will call in 2 days.", pl=CALM)[0], 0)

    def test_04_placeholder_integrity(self):
        pl = payload(unverified_estimates=["monthly_income"])
        rc, r = self.check(GOOD_DRAFT, pl=pl)
        self.assertEqual(codes(r), ["PLACEHOLDER_MISSING"])
        self.assertEqual(self.check(GOOD_DRAFT + " Income: [STAFF_VERIFY: income].", pl=pl)[0], 0)
        self.assertEqual(self.check(GOOD_DRAFT, brief="[STAFF_VERIFY: income]", pl=pl)[0], 0)
        self.assertEqual(self.check(GOOD_DRAFT + " [staff_verify: income]", pl=pl)[0], 15)

    def test_05_readability_limits(self):
        short = "We can help. " * 20  # 60 words
        self.assertEqual(self.check("We will call in 7 days. " + short)[0], 0)
        base = "We call in 7 days. "
        filler = "We can help. "
        n = (160 - len(dv.WORD_RE.findall(base))) // 3
        text160 = (base + filler * n).strip()
        extra = 160 - len(dv.WORD_RE.findall(text160))
        text160 = text160 + (" ok" * extra if extra else "")
        self.assertEqual(len(dv.WORD_RE.findall(text160)), 160)
        self.assertEqual(self.check(text160)[0], 0)
        rc, r = self.check(text160 + " ok")
        self.assertIn("DRAFT_TOO_LONG", codes(r))
        hard = ("Notwithstanding administrative reconsideration requirements, comprehensive documentation verification "
                "necessitates considerable institutional coordination, so eligibility determinations experience substantial delays. We will call in 7 days.")
        rc, r = self.check(hard)
        self.assertIn("READABILITY_GRADE_EXCEEDED", codes(r))
        self.assertGreater(Decimal_from(r["metrics"]["draft_fk_grade"]), Decimal_from("8.5"))
        brief90 = " ".join(["note"] * 90)
        self.assertEqual(self.check(GOOD_DRAFT, brief=brief90)[0], 0)
        rc, r = self.check(GOOD_DRAFT, brief=brief90 + " note")
        self.assertEqual(codes(r), ["STAFF_BRIEF_TOO_LONG"])

    def test_06_syllable_heuristic_and_grade_formula(self):
        for word, want in (("the", 1), ("make", 1), ("table", 2), ("beautiful", 3), ("a", 1), ("2026", 1), ("queue", 1), ("created", 2), ("business", 3)):
            self.assertEqual(dv.count_syllables(word), want, word)  # "created" and "business" are documented miscounts
        stats = dv.readability_stats("The cat sat on the mat.")
        self.assertEqual((stats["words"], stats["sentences"], stats["syllables"]), (6, 1, 6))
        self.assertEqual(stats["grade"].quantize(Decimal_from("0.01")), Decimal_from("-1.45"))
        self.assertEqual(dv.readability_stats("")["grade"], 0)
        self.assertEqual(dv.readability_stats("Line one\nLine two\nLine three")["sentences"], 3)

    def test_07_pii_echo_fails_closed_without_echo(self):
        samples = {"SSN": "SSN 123-45-6789", "PHONE": "call 210-555-0147", "EMAIL": "write jo.sample@example.org", "DOB": "born on 04/12/1989",
                   "STREET_ADDRESS": "visit 418 Oak Ridge Road", "SSN_LIKE_9_DIGITS": "id 123456789"}
        for label, fragment in samples.items():
            for field in ("draft", "brief"):
                draft = "We will call in 7 days. " + (fragment if field == "draft" else "")
                brief = fragment if field == "brief" else None
                rc, r = dv.verify_egress(PAYLOAD, draft, brief)
                self.assertEqual(rc, 15, (label, field))
                self.assertIn("PII_PATTERN_IN_TEXT", codes(r))
                self.assertIn(label, r["pii_categories"], (label, field))
                blob = json.dumps(r)
                for raw in ("123-45-6789", "210-555", "jo.sample", "04/12/1989", "Oak Ridge", "123456789"):
                    self.assertNotIn(raw, blob)

    def test_08_violation_output_never_echoes_input(self):
        draft = "Jordan Example, you are approved for $999 at 418 Oak Ridge Road. Call 210-555-0147 or jordan@example.org about 123-45-6789."
        rc, r = dv.verify_egress(PAYLOAD, draft, "Jordan Example SSN 123-45-6789 is guaranteed $12")
        self.assertEqual(rc, 15)
        blob = json.dumps(r)
        for raw in ("Jordan", "Example", "999", "Oak Ridge", "210-555", "jordan@", "123-45-6789", "$12"):
            self.assertNotIn(raw, blob)
        for v in r["violations"]:
            self.assertEqual(set(v) - {"count"}, {"code", "check", "field", "rule"})


def Decimal_from(text):
    from decimal import Decimal
    return Decimal(text)


class TestMcpVerifyTool(unittest.TestCase):
    def start(self, *args):
        client = Client(*args)
        self.addCleanup(client.close)
        client.handshake()
        return client

    def call(self, client, **arguments):
        resp = client.call("verify_draft_egress", arguments)
        self.assertIn("result", resp, resp)
        result = resp["result"]
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        return result["structuredContent"], result["isError"]

    def test_00_listed_with_schema_and_hint(self):
        c = self.start()
        tools = c.request("tools/list")["result"]["tools"]
        tool = next(t for t in tools if t["name"] == "verify_draft_egress")
        self.assertEqual(tool["inputSchema"]["required"], ["safe_for_claude_payload", "draft_text"])
        self.assertIs(tool["inputSchema"]["additionalProperties"], False)
        self.assertIs(tool["annotations"]["readOnlyHint"], True)
        self.assertEqual(len(tools), 3)

    def test_01_pass_violation_and_invalid_over_pipes(self):
        c = self.start()
        data, is_error = self.call(c, safe_for_claude_payload=PAYLOAD, draft_text=GOOD_DRAFT)
        self.assertEqual((data["status"], data["exit_code"], is_error), ("EGRESS_VERIFIED", 0, False))
        bad = "Jordan Example, you are approved. Call 210-555-0147. SSN 123-45-6789. We call in 3 days."
        data, is_error = self.call(c, safe_for_claude_payload=PAYLOAD, draft_text=bad, staff_brief_text="guaranteed $5")
        self.assertEqual((data["status"], data["exit_code"], is_error), ("EGRESS_POLICY_VIOLATION", 15, False))
        data, is_error = self.call(c, safe_for_claude_payload={"callback_window": "x"}, draft_text=bad)
        self.assertEqual((data["status"], data["exit_code"], is_error), ("INVALID_RECORD", 12, True))
        out = c.raw_stdout()
        for raw in ("Jordan", "210-555", "123-45-6789", "approved."):
            self.assertNotIn(raw, out)

    def test_02_argument_errors_are_protocol_errors(self):
        c = self.start()
        for args in ({}, {"draft_text": "x"}, {"safe_for_claude_payload": PAYLOAD}, {"safe_for_claude_payload": "x", "draft_text": "y"},
                     {"safe_for_claude_payload": PAYLOAD, "draft_text": 5}, {"safe_for_claude_payload": PAYLOAD, "draft_text": "x", "staff_brief_text": 5},
                     {"safe_for_claude_payload": PAYLOAD, "draft_text": "x", "extra": 1}):
            self.assertEqual(c.call("verify_draft_egress", args)["error"]["code"], -32602, args)
        self.assertEqual(c.request("ping")["result"], {})

    def test_03_audit_line_has_no_text_and_hint_turns_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            c = self.start("--audit-log", str(log))
            tools = c.request("tools/list")["result"]["tools"]
            self.assertTrue(all(t["annotations"]["readOnlyHint"] is False for t in tools))
            self.call(c, safe_for_claude_payload=PAYLOAD, draft_text="Jordan Example 123-45-6789 is approved. We call in 3 days.")
            self.call(c, safe_for_claude_payload=dict(PAYLOAD, anonymous_id="Jordan Example"), draft_text=GOOD_DRAFT)
            c.close()
            text = log.read_text(encoding="utf-8")
            lines = [json.loads(line) for line in text.splitlines()]
            self.assertEqual([line["exit_code"] for line in lines], [15, 0])
            self.assertEqual(lines[0]["anonymous_id"], "Client_0123456789")
            self.assertIsNone(lines[1]["anonymous_id"])
            self.assertIn("SSN", lines[0]["redacted_categories"])
            for frag in ("Jordan", "123-45-6789", "approved"):
                self.assertNotIn(frag, text)

    def test_04_unwritable_audit_log_releases_no_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.start("--audit-log", tmp)
            data, is_error = self.call(c, safe_for_claude_payload=PAYLOAD, draft_text=GOOD_DRAFT)
            self.assertTrue(is_error)
            self.assertEqual(data["status"], "AUDIT_LOG_UNAVAILABLE")


def csv_cli(*args, cwd=None, env_extra=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **(env_extra or {}))
    return subprocess.run([sys.executable, str(CSV_TOOL), "--now-utc", NOW, *args], capture_output=True, text=True, cwd=cwd, env=env)


RAW_FRAGMENTS = ("Jules", "Testcase", "Avery", "Fakename", "Skyler", "Imaginary", "210-555-0147", "900-00-0001", "skyler.imaginary", "example.org",
                 "big oak tree", "Conroe", "Prefers pickup", "low-sodium", "Behind on rent", "running low", "live anymore", "SNAP", "Submitted the form twice")
EXPECTED_ROW_EXITS = [0, 0, 10, 13, 13, 13, 0, 13, 10, 10, 10, 11, 14, 12, 0]


class TestCsvAdapter(unittest.TestCase):
    def test_00_sample_has_fifteen_rows_and_expected_exit_codes(self):
        header_map, rows = ci.read_rows(SAMPLE_CSV)
        self.assertEqual(len(rows), 15)
        got = []
        for i in range(1, 16):
            proc = csv_cli("--row", str(i), str(SAMPLE_CSV))
            got.append(proc.returncode)
            data = json.loads(proc.stdout)
            self.assertEqual(data["exit_code"], proc.returncode)
            for frag in RAW_FRAGMENTS:
                self.assertNotIn(frag, proc.stdout, (i, frag))
        self.assertEqual(got, EXPECTED_ROW_EXITS)
        self.assertEqual({0, 10, 11, 12, 13, 14}, set(got))

    def test_01_row_matches_direct_guardrail_evaluation(self):
        proc = csv_cli("--row", "13", str(SAMPLE_CSV))
        data = json.loads(proc.stdout)
        self.assertEqual((proc.returncode, data["status"], data["ai_drafting_allowed"]), (14, "HUMAN_SAFETY_SCREEN_REQUIRED", False))
        proc = csv_cli("--row", "15", str(SAMPLE_CSV))
        data = json.loads(proc.stdout)
        self.assertEqual(data["safe_for_claude_payload"]["estimated_monthly_benefit_usd"], "320.50")
        self.assertTrue(data["safe_for_claude_payload"]["callback_window"]["queue_overload_override"])
        data = json.loads(csv_cli("--row", "5", str(SAMPLE_CSV)).stdout)
        self.assertEqual(data["safe_for_claude_payload"]["unverified_estimates"], ["monthly_income"])
        data = json.loads(csv_cli("--row", "11", str(SAMPLE_CSV)).stdout)
        self.assertIn("LOCATION_UNSTRUCTURED_REDACTED", data["redacted_categories"])

    def test_02_digest_aggregates_without_pii(self):
        proc = csv_cli("--digest", str(SAMPLE_CSV))
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        counts = data["summary_counts"]
        self.assertEqual(counts["total_rows_scanned"], 15)
        self.assertEqual((counts["ready_for_caseworker"], counts["missing_info_holds"], counts["privacy_scrubbed_cases"]), (3, 4, 4))
        self.assertEqual((counts["human_safety_screen_required"], counts["urgent_crisis_escalations"], counts["broken_or_unreadable_rows"]), (2, 1, 1))
        self.assertEqual((counts["overloaded_queue_cases"], counts["stale_queue_snapshots"], counts["duplicate_cases_skipped"]), (1, 1, 1))
        self.assertEqual((data["sensor_status"], data["primary_bottleneck_signal"]), ("RED", "IMMEDIATE_CRISIS_HANDOFF_REQUIRED"))
        self.assertEqual(len(data["urgent_crisis_alerts"]), 1)
        labels = [c["row"] for c in data["cases"]] + [b["row"] for b in data["broken_or_unreadable_records"]] + [u["row"] for u in data["urgent_crisis_alerts"]]
        self.assertEqual(len(labels), 14 + 1)  # 15 rows: 1 duplicate skipped, the urgent row appears in cases and alerts
        for label in labels:
            self.assertRegex(label, r"^ROW_[0-9A-F]{10}$")
        for frag in RAW_FRAGMENTS + ("FS-001", "FS-002", "BN-013", ".csv", "Hayden", "Kendall"):
            self.assertNotIn(frag, proc.stdout, frag)

    def test_03_labels_are_hashed_and_salted(self):
        self.assertEqual(ci.row_label(3), "ROW_" + hashlib.sha256(b"ROW:3").hexdigest()[:10].upper())
        salted = csv_cli("--digest", str(SAMPLE_CSV), env_extra={"INTAKE_ANON_SALT": "pepper"})
        plain = csv_cli("--digest", str(SAMPLE_CSV))
        first = json.loads(salted.stdout)["cases"][0]["row"]
        self.assertEqual(first, "ROW_" + hashlib.sha256(b"pepperROW:1").hexdigest()[:10].upper())
        self.assertNotEqual(first, json.loads(plain.stdout)["cases"][0]["row"])

    def test_04_zero_disk_writes_and_zero_temp_files(self):
        with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as tmpdir:
            env_extra = {"TMPDIR": tmpdir, "TEMP": tmpdir, "TMP": tmpdir}

            def listing(*dirs):
                return sorted(str(p) for d in dirs for p in Path(d).rglob("*") if "__pycache__" not in p.parts)

            repo_before = listing(ROOT)
            before = listing(work, tmpdir)
            for args in (("--digest", str(SAMPLE_CSV)), ("--row", "9", str(SAMPLE_CSV)), ("--row", "12", str(SAMPLE_CSV)), ("--row", "14", str(SAMPLE_CSV))):
                csv_cli(*args, cwd=work, env_extra=env_extra)
            self.assertEqual(listing(work, tmpdir), before)
            self.assertEqual(before, [])
            self.assertEqual(listing(ROOT), repo_before)

    def test_05_static_audit_forbids_writes(self):
        self.assertEqual(sc.audit_no_disk_write(CSV_TOOL, ROOT), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "core").mkdir()
            bad = {
                "a.py": "open('x', 'w')\n", "b.py": "import tempfile\n", "c.py": "from pathlib import Path\nPath('x').write_text('y')\n",
                "d.py": "open('x', mode='a')\n", "e.py": "from pathlib import Path\nPath('x').open('w')\n", "f.py": "m = 'r'\nopen('x', m)\n",
                "g.py": "import shutil\n", "h.py": "from pathlib import Path\nPath('x').mkdir()\n", "i.py": "open('x', 'rb+')\n",
            }
            for name, src in bad.items():
                (root / "core" / name).write_text(src)
                self.assertTrue(sc.audit_no_disk_write(root / "core" / name, root), name)
            (root / "core" / "ok.py").write_text("from pathlib import Path\nPath('x').open('r', encoding='utf-8')\nopen('y')\nopen('z', 'rb')\n")
            self.assertEqual(sc.audit_no_disk_write(root / "core" / "ok.py", root), [])
        tree = ast.parse(CSV_TOOL.read_text(encoding="utf-8"))
        self.assertFalse([n for n in ast.walk(tree) if isinstance(n, ast.Import) and any(a.name in ("tempfile", "shutil") for a in n.names)])

    def test_06_row_argument_errors(self):
        self.assertEqual(csv_cli("--row", "0", str(SAMPLE_CSV)).returncode, 1)
        self.assertEqual(csv_cli("--row", "16", str(SAMPLE_CSV)).returncode, 1)
        self.assertEqual(csv_cli("--row", "x", str(SAMPLE_CSV)).returncode, 2)
        self.assertEqual(csv_cli("--row", "1").returncode, 2)
        self.assertEqual(csv_cli(str(SAMPLE_CSV)).returncode, 2)
        self.assertEqual(csv_cli("--digest", str(SAMPLE_CSV), "--row", "1").returncode, 2)
        self.assertEqual(csv_cli("--digest", str(SAMPLE_CSV), str(SAMPLE_CSV)).returncode, 2)
        self.assertEqual(csv_cli("--row", "1", str(ROOT / "samples" / "missing.csv")).returncode, 1)

    def test_07_dedup_urgent_never_skipped_and_extra_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.csv"
            head = "Case Reference,Program Type,Intake Notes,Human Safety Screened,Contact Email\n"
            body = (
                "A-1,Food Assistance,fine,Yes,\n"
                "A-1,Food Assistance,fine,Yes,\n"
                "U-1,Food Assistance,I want to kill myself,No,\n"
                "U-1,Food Assistance,I want to kill myself,No,\n"
                "E-1,Food Assistance,,No,jo.sample@example.org\n"
            )
            path.write_text(head + body, encoding="utf-8", newline="")
            data = json.loads(csv_cli("--digest", str(path)).stdout)
            self.assertEqual(data["summary_counts"]["duplicate_cases_skipped"], 1)
            self.assertEqual(data["summary_counts"]["urgent_crisis_escalations"], 2)
            proc = csv_cli("--row", "5", str(path))
            out = json.loads(proc.stdout)
            self.assertEqual(proc.returncode, 10)
            self.assertIn("UNKNOWN_FIELD_PII_DROPPED", out["redacted_categories"])
            self.assertNotIn("jo.sample", proc.stdout)
            self.assertEqual(out["unknown_fields_ignored"], 1)

    def test_08_bad_files_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = {
                "dup.csv": "Case Reference,Case Ref,Program Type\nA,B,Food Assistance\n",
                "nohdr.csv": "Name,Notes\nA,B\n",
                "empty.csv": "",
                "ragged.csv": "Case Reference,Program Type\nA,Food Assistance,extra\n",
            }
            for name, text in cases.items():
                (Path(tmp) / name).write_text(text, encoding="utf-8", newline="")
            for name in ("dup.csv", "nohdr.csv", "empty.csv"):
                proc = csv_cli("--row", "1", str(Path(tmp) / name))
                self.assertEqual(proc.returncode, 12, name)
                self.assertEqual(json.loads(proc.stdout)["status"], "INVALID_RECORD")
            proc = csv_cli("--row", "1", str(Path(tmp) / "ragged.csv"))
            self.assertEqual(proc.returncode, 12)
            (Path(tmp) / "bad.csv").write_bytes(b"Case Reference,Program Type\n\xff\xfe,x\n")
            self.assertEqual(csv_cli("--row", "1", str(Path(tmp) / "bad.csv")).returncode, 12)

    def test_09_bom_and_crlf_are_handled(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bom.csv"
            path.write_bytes(b"\xef\xbb\xbfCase Reference,Program Type,Documents Provided\r\nB-1,Food Assistance,\"household_size_verified, zip_or_county_confirmed\"\r\n")
            proc = csv_cli("--row", "1", str(path))
            self.assertEqual(proc.returncode, 0)

    def test_10_audit_log_lines_have_no_pii(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            csv_cli("--row", "9", str(SAMPLE_CSV), "--audit-log", str(log))
            csv_cli("--digest", str(SAMPLE_CSV), "--audit-log", str(log))
            text = log.read_text(encoding="utf-8")
            lines = [json.loads(line) for line in text.splitlines()]
            self.assertEqual([line["exit_code"] for line in lines], [10, 0])
            self.assertTrue(lines[1]["status"].startswith("DIGEST_"))
            for frag in RAW_FRAGMENTS:
                self.assertNotIn(frag, text)
            proc = csv_cli("--row", "1", str(SAMPLE_CSV), "--audit-log", tmp)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout.strip(), "")


class TestVerifierHardening(unittest.TestCase):
    def check(self, draft, brief=None, pl=None):
        return dv.verify_egress(PAYLOAD if pl is None else pl, draft, brief)

    def test_00_unicode_spaces_and_zero_width_do_not_hide_commitments(self):
        sneaky = [
            "You\u00a0are\u00a0approved.", "You\u2009are\u202fapproved.", "You are appr\u200boved.", "gua\u200crantee\u200d this.",
            "\ufeffYou are approved.", "You\u2019ve been approved.", "You\u2019re definitely eligible.", "Approval\u3000is confirmed.",
            "YOU\u00a0ARE\u00a0APPROVED", "You are appro\u00advedn't. You are approved.",
        ]
        for phrase in sneaky:
            rc, r = self.check("We will call in 7 days. " + phrase)
            self.assertEqual(rc, 15, phrase)
            self.assertIn("commitment_language", {v["check"] for v in r["violations"]}, phrase)
            self.assertIn("draft_text", r["metrics"]["normalized_fields"], phrase)
            self.assertNotIn("approved", json.dumps(r))
        rc, r = self.check(GOOD_DRAFT, brief="You\u00a0are\u00a0approved.")
        self.assertEqual(r["violations"][0]["field"], "staff_brief_text")

    def test_01_promise_drift_sees_through_unicode_forms(self):
        for draft in ("We will call in 3\u00a0days.", "We will call in 3\u200b days.", "We will call in \uff13 days.", "We will call in 3\u20137 days.",
                      "We will call in 3\u2013\u200b7 days."):
            rc, r = self.check(draft)
            self.assertIn("PROMISE_DRIFT_STANDARD_QUOTED", codes(r), draft)
        self.assertEqual(self.check("We will call in about \uff17\u00a0business days.")[0], 0)

    def test_02_placeholder_marker_survives_invisible_characters(self):
        pl = payload(unverified_estimates=["monthly_income"])
        self.assertEqual(self.check(GOOD_DRAFT + " [STAFF_\u200bVERIFY: income]", pl=pl)[0], 0)
        self.assertEqual(self.check(GOOD_DRAFT, brief="[STAFF_VERIFY\uff1a income]", pl=pl)[0], 0)
        self.assertEqual(self.check(GOOD_DRAFT, pl=pl)[0], 15)

    def test_03_pii_echo_sees_through_invisible_characters(self):
        for text in ("SSN 123-45-\u200b6789", "call 210\u00a0555\u00a00147", "write jo.sample@exa\u200bmple.org", "id \uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19"):
            rc, r = self.check("We will call in 7 days. " + text)
            self.assertEqual(rc, 15, text)
            self.assertIn("PII_PATTERN_IN_TEXT", codes(r), text)
            blob = json.dumps(r)
            for raw in ("123-45", "210", "jo.sample", "123456789"):
                self.assertNotIn(raw, blob)

    def test_04_normalization_function_is_stable_and_ascii_safe(self):
        out = dv.normalize_egress_text("\u2018hi\u2019 \u201cthere\u201d\u2014ok\u00a0now\u200b\x00\u2028end")
        self.assertEqual(out, "'hi' \"there\"-ok now\nend")
        self.assertEqual(dv.normalize_egress_text(out), out)
        self.assertEqual(dv.normalize_egress_text("plain"), "plain")

    def test_05_malformed_and_non_finite_currency_is_unverifiable_not_an_exception(self):
        pl = payload(estimated_monthly_benefit_usd="1000")
        for bad in ("$1,000.00.50", "$NaN", "$nan", "$Infinity", "$inf", "$1,00", "$12,34,567", "$1.2.3", "$5k", "$3M", "1,000.00.50 dollars"):
            rc, r = self.check("We will call in 7 days, about " + bad + ".", pl=pl)
            self.assertEqual(rc, 15, bad)
            self.assertEqual(codes(r), ["CURRENCY_UNVERIFIABLE"], bad)
            self.assertNotIn("NaN", json.dumps(r))
        for ok in ("$1,000", "$1000", "$1,000.00", "$1000.0"):
            self.assertEqual(self.check("We will call in 7 days, about " + ok + ".", pl=pl)[0], 0, ok)
        rc, r = self.check("We will call in 7 days, about $" + "9" * 5000 + ".", pl=pl)
        self.assertEqual((rc, codes(r)), (15, ["CURRENCY_MISMATCH"]))
        rc, r = self.check("We will call in " + "9" * 5000 + " days or 7 days.", pl=pl)  # a huge number must not raise
        self.assertEqual((rc, r["status"]), (0, "EGRESS_VERIFIED"))

    def test_06_unexpected_internal_error_fails_closed_without_echo(self):
        with mock.patch.object(dv, "readability_stats", side_effect=RuntimeError("Jordan-Example-123-45-6789")):
            rc, r = dv.verify_egress(PAYLOAD, "We will call in 7 days.", None)
        self.assertEqual((rc, r["status"], codes(r)), (15, "EGRESS_POLICY_VIOLATION", ["VERIFIER_INTERNAL_ERROR"]))
        self.assertNotIn("Jordan", json.dumps(r))
        self.assertEqual(set(r["checks"].values()), {"FAIL"})

    def test_07_audit_decimal_parse_covers_json_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "core").mkdir()
            cases = {
                "a.py": ("import json\njson.load(f)\n", True),
                "b.py": ("import json\nfrom decimal import Decimal\njson.load(f, parse_float=Decimal)\n", False),
                "c.py": ("import json\njson.loads('1')\njson.load(f, parse_float=float)\n", True),
                "d.py": ("import json\nfrom decimal import Decimal\njson.loads('1', parse_float=Decimal)\n", False),
            }
            for name, (src, flagged) in cases.items():
                (root / "core" / name).write_text(src)
                errors = sc.audit_decimal_parse(root / "core" / name, root)
                self.assertEqual(bool(errors), flagged, (name, errors))
        for core_file in sorted((ROOT / "core").glob("*.py")):
            self.assertEqual(sc.audit_decimal_parse(core_file, ROOT, require_call=core_file.name == "intake_guardrail.py"), [], core_file.name)

    def test_08_indirect_write_bans(self):
        banned = {
            "a.py": "import sqlite3\n", "b.py": "import shelve\n", "c.py": "import dbm\n", "d.py": "import dbm.dumb\n",
            "e.py": "from sqlite3 import connect\n", "f.py": "import logging\nlogging.FileHandler('x')\n",
            "g.py": "from logging import FileHandler\n", "h.py": "import logging.handlers\nlogging.handlers.RotatingFileHandler('x')\n",
            "i.py": "import os\nos.open('x', 0)\n", "j.py": "import os\nos.write(1, b'x')\n", "k.py": "from os import open\n",
            "l.py": "from os import write\n", "m.py": "import logging\nlogging.basicConfig(filename='x')\n", "n.py": "import os\nos.fdopen(1, 'w')\n",
            "o.py": "import os\nos.pwrite(1, b'x', 0)\n",
        }
        fine = {
            "p.py": "import logging\nlog = logging.getLogger('x')\nlog.warning('y')\n", "q.py": "import os\nos.environ.get('X')\n",
            "r.py": "import sys\nsys.stdout.buffer.write(b'x')\n", "s.py": "import logging\nlogging.basicConfig(level=10)\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "core").mkdir()
            for name, src in banned.items():
                (root / "core" / name).write_text(src)
                self.assertTrue(sc.audit_no_disk_write(root / "core" / name, root), name)
            for name, src in fine.items():
                (root / "core" / name).write_text(src)
                self.assertEqual(sc.audit_no_disk_write(root / "core" / name, root), [], name)
        for rel in sc.NO_WRITE_FILES:
            self.assertEqual(sc.audit_no_disk_write(ROOT / rel, ROOT), [], rel)


class TestEvalScaffold(unittest.TestCase):
    def test_00_scaffold_is_honestly_empty(self):
        text = EVAL_SCAFFOLD.read_text(encoding="utf-8")
        self.assertIn("Status: Pending live human/Claude execution - 0/15 runs completed", text)
        rows = [line for line in text.splitlines() if line.startswith("| ") and line.split("|")[1].strip().isdigit()]
        self.assertEqual(len(rows), 15)
        for line in rows:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            self.assertTrue(cells[0].isdigit())
            self.assertEqual([c for c in cells[1:] if c], [], line)


if __name__ == "__main__":
    unittest.main()
