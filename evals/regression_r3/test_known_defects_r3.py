#!/usr/bin/env python3
"""Black-box regression suite r3 for core/intake_guardrail.py (v1.2.1).
Runs the CLI as a subprocess against the checked-out repository; never edits it.
Usage: python evals/regression_r3/test_known_defects_r3.py [optional path to an archive containing intake_guardrail.py]
All D-tests are permanent passing assertions (no expectedFailure markers). B-tests characterize limits code cannot remove.
Synthetic tests only: passing is not evidence of real-client safety, HIPAA compliance, or field effectiveness."""
import hashlib, json, os, re, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
_zip_args = [a for a in sys.argv[1:] if a.endswith(".zip")]
for _a in _zip_args:
    sys.argv.remove(_a)
if _zip_args:  # optional: test an externally supplied archive instead of this repository tree
    import zipfile
    _ext = tempfile.mkdtemp()
    zipfile.ZipFile(_zip_args[0]).extractall(_ext)
    SCRIPT = next(Path(_ext).rglob("intake_guardrail.py"))
else:
    SCRIPT = ROOT / "core" / "intake_guardrail.py"
NOW = "2026-12-19T12:00:00Z"
_tmp = tempfile.TemporaryDirectory()
os.environ.pop("INTAKE_ANON_SALT", None)


def tearDownModule():
    _tmp.cleanup()


BASE = {"case_ref": "X-1", "program_type": "benefits_navigation", "documents_provided": ["photo_id"],
        "queue_metrics": {"current_backlog_days": "2", "this_case_effort_days": "0.5", "safety_buffer_days": "2", "standard_promised_days": "3"}}
COMPLETE = {"case_ref": "OK-1", "program_type": "food_assistance", "documents_provided": ["household_size_verified", "zip_or_county_confirmed"],
            "queue_metrics": {"current_backlog_days": "1", "this_case_effort_days": "0.25", "safety_buffer_days": "2", "standard_promised_days": "3"}}


def case(base=None, **kw):
    d = json.loads(json.dumps(base or BASE))
    d.update(kw)
    return d


def cli(*args, stdin=None):
    return subprocess.run([sys.executable, str(SCRIPT), "--now-utc", NOW, *args], input=stdin,
                          capture_output=True, text=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))


def run(d, *args):
    p = cli(*args, stdin=json.dumps(d))
    try:
        o = json.loads(p.stdout)
    except Exception:
        o = {}
    return p.returncode, o, p.stdout


def payload(o):
    return o.get("safe_for_claude_payload", {})


class Controls(unittest.TestCase):
    def test_C01_dashed_ssn_scrubbed(self):
        rc, o, out = run(case(intake_notes="SSN 123-45-6789"))
        self.assertEqual(rc, 10)
        self.assertNotIn("123-45-6789", out)

    def test_C02_listed_crisis_phrase_blocks_ai(self):
        rc, o, out = run(case(intake_notes="I want to kill myself"))
        self.assertEqual(rc, 11)
        self.assertFalse(o["ai_drafting_allowed"])
        self.assertNotIn("kill myself", out)

    def test_C03_undashed_nine_digits_scrubbed(self):
        rc, o, out = run(case(intake_notes="ssn 123456789"))
        self.assertEqual(rc, 10)
        self.assertNotIn("123456789", out)

    def test_C04_filename_pii_hashed_in_digest(self):
        d = Path(_tmp.name) / "c04"
        d.mkdir(exist_ok=True)
        (d / "Jordan_Example_123-45-6789.json").write_text(json.dumps(case(case_ref="SAFE-01", client_name="Jordan Example", intake_notes="pantry pickup")))
        p = cli("--digest", str(d))
        self.assertEqual(p.returncode, 0)
        self.assertNotIn("123-45-6789", p.stdout)
        self.assertNotIn("Jordan", p.stdout)


class ClosedDefects(unittest.TestCase):
    """D01-D14 (D04 was never a defect). All permanent passing assertions."""

    def assert_free_text_absent(self, text_fragment, record):
        rc, o, out = run(record)
        self.assertIn(rc, (10, 14))
        self.assertNotIn(text_fragment, out)
        self.assertEqual(payload(o)["sanitized_notes"], "[FREE_TEXT_OMITTED_LOCAL_ONLY]")
        self.assertFalse(o["ai_drafting_allowed"])
        return o

    def test_D01_spaced_ssn(self):
        self.assert_free_text_absent("123 45 6789", case(intake_notes="SSN 123 45 6789 on file"))

    def test_D02_slash_phone(self):
        self.assert_free_text_absent("210/555/0194", case(intake_notes="call 210/555/0194"))

    def test_D03_unlabeled_dob(self):
        self.assert_free_text_absent("4/12/89", case(intake_notes="born 4/12/89"))
        self.assert_free_text_absent("04/12/1989", case(intake_notes="04/12/1989"))

    def test_D05_two_letter_name(self):
        o = self.assert_free_text_absent("Li asked", case(client_name="Li Wu", intake_notes="Li asked about pay stubs"))
        self.assertIn("CLIENT_NAME_IN_FREE_TEXT", o["redacted_categories"])

    def test_D06_case_ref_never_echoed(self):
        rc, o, out = run(case(case_ref="Maria-Lopez-01", intake_notes="needs help"))
        self.assertNotIn("Maria", out)
        self.assertNotIn("Lopez", out)
        want = "Client_" + hashlib.sha256(b"Maria-Lopez-01").hexdigest()[:10].upper()
        self.assertEqual(payload(o)["anonymous_id"], want)
        rc, o, out = run(case(case_ref="123-45-6789", intake_notes=""))
        self.assertNotIn("123-45-6789", out)

    def test_D07_paraphrased_ideation_fails_closed(self):
        rc, o, out = run(case(intake_notes="he says he does not see the point in going on and has stopped eating"))
        self.assertEqual(rc, 14)
        self.assertFalse(o["ai_drafting_allowed"])
        self.assertTrue(o["human_safety_screen_required"])

    def test_D08_paraphrased_ideation_variant_fails_closed(self):
        rc, o, out = run(case(intake_notes="she wants to disappear and everyone would be better off without her"))
        self.assertEqual(rc, 14)
        self.assertFalse(o["ai_drafting_allowed"])

    def test_D09_street_address_boundary_does_not_corrupt_structured_fields(self):
        rec = case(intake_notes="Household with 3 kids and lives at 123 Main Blvd near the school", household_size=3,
                   state_or_county="Montgomery County, TX", human_safety_screened=True)
        rc, o, out = run(rec)
        self.assertEqual(rc, 10)
        self.assertIn("STREET_ADDRESS", o["redacted_categories"])
        self.assertEqual(payload(o)["household_size"], 3)
        self.assertEqual(payload(o)["state_or_county"], "Montgomery County, TX")
        self.assertNotIn("Main Blvd", out)
        self.assertNotIn("kids", out)
        rc, o, out = run(case(intake_notes="", state_or_county="123 Main Blvd, Conroe", household_size=3))
        self.assertEqual(payload(o)["state_or_county"], "[REDACTED_LOCATION]")
        self.assertEqual(payload(o)["household_size"], 3)
        self.assertNotIn("Main", out)

    def test_D10_unknown_field_pii_not_echoed(self):
        rc, o, out = run(case(intake_notes="", extra_contact={"note": "SSN 123-45-6789", "ph": "210/555/0194"}))
        self.assertEqual(rc, 10)
        self.assertIn("UNKNOWN_FIELD_PII_DROPPED", o["redacted_categories"])
        for frag in ("123-45-6789", "555/0194", "extra_contact"):
            self.assertNotIn(frag, out)

    def test_D11_duplicate_case_ref_files_do_not_inflate_digest(self):
        d = Path(_tmp.name) / "d11"
        d.mkdir(exist_ok=True)
        for name in ("a.json", "b.json", "c.json"):
            (d / name).write_text(json.dumps(case(intake_notes="x", human_safety_screened=True)))
        p = cli("--digest", str(d))
        data = json.loads(p.stdout)
        self.assertEqual(data["summary_counts"]["duplicate_cases_skipped"], 2)
        self.assertEqual(data["top_recurring_missing_documents"][0]["missing_count"], 1)

    def test_D12_stale_queue_snapshot_holds_in_commit(self):
        qm = dict(COMPLETE["queue_metrics"], as_of_utc="2026-12-18T11:00:00Z")
        rc, o, out = run(case(COMPLETE, intake_notes="", queue_metrics=qm))
        self.assertEqual(rc, 13)
        self.assertTrue(o["queue_metrics_stale"])
        qm_fresh = dict(COMPLETE["queue_metrics"], as_of_utc="2026-12-19T06:00:00Z")
        self.assertEqual(run(case(COMPLETE, intake_notes="", queue_metrics=qm_fresh))[0], 0)

    def test_D13_arbitrary_unscreened_text_fails_closed_without_keywords(self):
        for text in ("Prefers Thursday afternoon pickups.", "zzzqqq plain words", "Xylophone"):
            rc, o, out = run(case(COMPLETE, intake_notes=text))
            self.assertEqual(rc, 14, text)
            self.assertFalse(o["ai_drafting_allowed"])
            self.assertNotIn(text, out)

    def test_D14_audit_log_is_valid_jsonl_without_pii(self):
        log = Path(_tmp.name) / "audit.jsonl"
        recs = [case(intake_notes="SSN 123-45-6789 call 210/555/0194", client_name="Jordan Example"),
                case(intake_notes="I want to kill myself, Jordan Example 123-45-6789"),
                case(intake_notes="plain unscreened words about Jordan")]
        codes = [cli("--audit-log", str(log), stdin=json.dumps(r)).returncode for r in recs]
        self.assertEqual(codes, [10, 11, 14])
        text = log.read_text(encoding="utf-8")
        lines = [json.loads(line) for line in text.splitlines()]
        self.assertEqual([line["exit_code"] for line in lines], [10, 11, 14])
        for line in lines:
            self.assertEqual(set(line), {"timestamp_utc", "anonymous_id", "program_type", "mode", "exit_code", "status", "ai_drafting_allowed", "redacted_categories"})
        for frag in ("Jordan", "123-45-6789", "555/0194", "kill myself", "unscreened words"):
            self.assertNotIn(frag, text)


class ClosedDefectsV121(unittest.TestCase):
    def test_D15_unstructured_location_redacted_with_exit_10(self):
        rc, o, out = run(case(intake_notes="", state_or_county="Maria Lopez lives in Conroe TX"))
        self.assertEqual(rc, 10)
        self.assertIn("LOCATION_UNSTRUCTURED_REDACTED", o["redacted_categories"])
        self.assertEqual(payload(o)["state_or_county"], "[REDACTED_LOCATION]")
        self.assertNotIn("Maria", out)
        self.assertNotIn("Conroe", out)
        for good in ("Montgomery County, TX", "Texas", "tx", "UNSPECIFIED", ""):
            rc, o, out = run(case(COMPLETE, intake_notes="", state_or_county=good))
            self.assertEqual(rc, 0, good)
            self.assertNotIn("LOCATION_UNSTRUCTURED_REDACTED", o["redacted_categories"])
        rc, o, out = run(case(COMPLETE, intake_notes="", state_or_county=None))
        self.assertEqual(rc, 0)

    def test_D16_arbitrary_filenames_are_hashed_unconditionally(self):
        d = Path(_tmp.name) / "d16"
        d.mkdir(exist_ok=True)
        (d / "Maria_Lopez.json").write_text(json.dumps(case(case_ref="A-1", intake_notes="x", human_safety_screened=True)))
        (d / "Lopez_urgent.json").write_text(json.dumps(case(case_ref="A-2", intake_notes="I want to kill myself")))
        (d / "Lopez_broken.json").write_text("{corrupt")
        p = cli("--digest", str(d))
        self.assertEqual(p.returncode, 0)
        data = json.loads(p.stdout)
        labels = [c["file"] for c in data["cases"]] + [a["file"] for a in data["urgent_crisis_alerts"]] + [b["file"] for b in data["broken_or_unreadable_records"]]
        self.assertEqual(len(labels), 4)
        for label in labels:
            self.assertRegex(label, r"^FILE_[0-9A-F]{10}$")
        self.assertIn("FILE_" + hashlib.sha256(b"Maria_Lopez.json").hexdigest()[:10].upper(), labels)
        for frag in ("Maria", "Lopez", ".json"):
            self.assertNotIn(frag, p.stdout)


class ClaimBoundaries(unittest.TestCase):
    """Characterizations of limits that code cannot remove. Passing means the limit still holds and must stay documented."""

    def test_B01_declared_provenance_is_unverified(self):
        base = case(intake_notes="x", human_safety_screened=True)
        _, assumed, _ = run(dict(base, field_provenance={"monthly_income": "ASSUMED"}))
        _, measured, _ = run(dict(base, field_provenance={"monthly_income": "MEASURED"}))
        self.assertEqual(payload(assumed)["unverified_estimates"], ["monthly_income"])
        self.assertEqual(payload(measured)["unverified_estimates"], [])  # the label alone decides; nothing checks it

    def test_B03_name_shaped_region_fits_the_location_grammar(self):
        rc, o, out = run(case(COMPLETE, intake_notes="", state_or_county="Maria Lopez, TX"))
        self.assertEqual(payload(o)["state_or_county"], "Maria Lopez, TX")  # grammar bounds shape, not meaning

    def test_B02_human_safety_screened_is_an_unverified_assertion(self):
        rc, o, out = run(case(COMPLETE, intake_notes="never read by any human", human_safety_screened=True))
        self.assertEqual((rc, o["ai_drafting_allowed"]), (0, True))
        self.assertTrue(o["human_safety_screen_attested"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
