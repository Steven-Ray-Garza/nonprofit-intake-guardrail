#!/usr/bin/env python3
"""Automated verification & adversarial tests for the Nonprofit Intake Guardrail (v1.2.1).

Synthetic tests only. Passing them is not evidence of real-client safety, HIPAA compliance,
or field effectiveness."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "core" / "intake_guardrail.py"
SAFETY = ROOT / "safety_check.py"
SAMPLES = ROOT / "samples"
NOW = "2026-12-19T12:00:00Z"
os.environ.pop("INTAKE_ANON_SALT", None)
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT))
import intake_guardrail as ig  # noqa: E402
import safety_check as sc  # noqa: E402
FILE_LABEL = re.compile(r"FILE_[0-9A-F]{10}")

BASE = {
    "case_ref": "X-1",
    "program_type": "benefits_navigation",
    "documents_provided": ["photo_id"],
    "queue_metrics": {"current_backlog_days": "2", "this_case_effort_days": "0.5", "safety_buffer_days": "2", "standard_promised_days": "3"},
}
COMPLETE = {
    "case_ref": "OK-1",
    "program_type": "food_assistance",
    "documents_provided": ["household_size_verified", "zip_or_county_confirmed"],
    "queue_metrics": {"current_backlog_days": "1", "this_case_effort_days": "0.25", "safety_buffer_days": "2", "standard_promised_days": "3"},
}


def case(base=None, **kw):
    d = json.loads(json.dumps(base or BASE))
    d.update(kw)
    return d


def run_cli(*args, stdin_text=None, env_extra=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **(env_extra or {}))
    return subprocess.run([sys.executable, str(SCRIPT), *args], input=stdin_text, capture_output=True, text=True, env=env)


def run(record, *args):
    proc = run_cli("--now-utc", NOW, *args, stdin_text=json.dumps(record))
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        data = {}
    return proc.returncode, data, proc.stdout


class TestSafetyAudit(unittest.TestCase):
    def test_00_repo_audit_passes(self):
        proc = subprocess.run([sys.executable, str(SAFETY)], capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stdout)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "PASS")
        self.assertTrue(data["offline_zero_network_verified"])
        self.assertEqual(set(data["python_files_audited"]), {"core/intake_guardrail.py", "core/mcp_server.py", "core/draft_verifier.py", "core/csv_ingest.py", "safety_check.py", "tests/test_demo.py", "tests/test_mcp_server.py", "tests/test_egress_and_csv.py", "evals/regression_r3/test_known_defects_r3.py", "evals/differential_parity.py", "evals/surge_replay.py", "evals/mutation_audit.py"})

    def test_01_audit_detects_prohibited_constructs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = {
                "net.py": "import socket\n",
                "proc.py": "import subprocess\n",
                "evals_ok_dir_proc.py": "import subprocess\n",
                "dyn.py": "eval('1')\n",
                "imp.py": "import importlib\n",
                "lookup.py": "getattr(__builtins__, 'ev' + 'al')\n",
                "lookup2.py": "getattr(x, '__import__')\n",
                "osx.py": "import os\nos.system('x')\n",
                "third.py": "import requests_not_stdlib_xyz\n",
            }
            for name, src in bad.items():
                (root / name).write_text(src)
                self.assertTrue(sc.audit_python(root / name, root), name)
            (root / "tests").mkdir()
            (root / "tests" / "t.py").write_text("import subprocess\n")
            self.assertEqual(sc.audit_python(root / "tests" / "t.py", root), [])
            (root / "ok.py").write_text("import json\nprint(json.dumps({}))\n")
            self.assertEqual(sc.audit_python(root / "ok.py", root), [])
            (root / "t.py").write_text("import json\njson.loads('1')\n")
            self.assertTrue(sc.audit_decimal_parse(root / "t.py", root))

    def docs_tree(self, root, index=None, js="var ok = document.getElementById('x');\nok.textContent = 'evaluate';\n", css="body { color: #111; }\n"):
        page = index
        if page is None:
            page = ('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n'
                    '<meta http-equiv="Content-Security-Policy" content="' + sc.DOCS_CSP + '">\n'
                    '<link rel="stylesheet" href="styles.css"></head>\n<body><img src="data:image/png;base64,AA==" alt="">'
                    '<script src="app.js"></script></body></html>\n')
        docs = root / "docs"
        docs.mkdir(parents=True, exist_ok=True)
        (docs / "index.html").write_text(page)
        (docs / "app.js").write_text(js)
        (docs / "styles.css").write_text(css)

    def test_02_docs_audit_accepts_clean_pages(self):
        self.assertIn("connect-src 'none'", sc.DOCS_CSP)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(sc.audit_docs(root), [])
            self.docs_tree(root)
            self.assertEqual(sc.audit_docs(root), [])
        self.assertEqual(sc.audit_docs(ROOT), [])

    def test_03_docs_audit_rejects_missing_or_weakened_csp(self):
        good = sc.DOCS_CSP
        meta = '<meta http-equiv="Content-Security-Policy" content="%s">'
        shell = '<!DOCTYPE html><html><head>%s</head><body><script src="app.js"></script></body></html>\n'
        variants = {
            "missing": shell % "",
            "weakened_connect": shell % (meta % good.replace("connect-src 'none'", "connect-src *")),
            "connect_removed": shell % (meta % good.replace("connect-src 'none'; ", "")),
            "unsafe_inline": shell % (meta % good.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'")),
            "reordered": shell % (meta % "; ".join(reversed(good.split("; ")))),
            "duplicated": shell % ((meta % good) * 2),
            "wrong_header": shell % ('<meta http-equiv="X-Policy" content="%s">' % good),
        }
        for name, page in variants.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.docs_tree(root, index=page)
                errors = sc.audit_docs(root)
                self.assertTrue(any("Content-Security-Policy" in e for e in errors), (name, errors))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "docs").mkdir()
            self.assertEqual(sc.audit_docs(Path(tmp)), ["docs/index.html: missing"])

    def test_04_docs_audit_rejects_inline_and_external_html(self):
        csp = '<meta http-equiv="Content-Security-Policy" content="%s">' % sc.DOCS_CSP
        shell = '<!DOCTYPE html><html><head>' + csp + '%s</head><body>%s<script src="app.js"></script></body></html>\n'
        bad = {
            "inline_script": shell % ("", "<script>var a = 1;</script>"),
            "onclick": shell % ("", '<button onclick="go()">x</button>'),
            "onchange": shell % ("", '<input onchange="go()">'),
            "external_script": shell % ("", '<script src="https://cdn.example.org/x.js"></script>'),
            "http_script": shell % ("", '<script src="http://example.org/x.js"></script>'),
            "protocol_relative_script": shell % ("", '<script src="//cdn.example.org/x.js"></script>'),
            "external_link": shell % ('<link rel="stylesheet" href="https://example.org/s.css">', ""),
            "external_img": shell % ("", '<img src="https://example.org/a.png" alt="">'),
            "inline_style_block": shell % ("<style>body { color: red; }</style>", ""),
            "inline_style_attr": shell % ("", '<p style="color: red">x</p>'),
            "iframe": shell % ("", '<iframe src="x.html"></iframe>'),
            "base_tag": shell % ('<base href="x/">', ""),
        }
        for name, page in bad.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.docs_tree(root, index=page)
                self.assertTrue(sc.audit_docs(root), name)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.docs_tree(root, index=shell % ('<link rel="stylesheet" href="styles.css">', '<img src="data:image/png;base64,AA==" alt="">'))
            self.assertEqual(sc.audit_docs(root), [])

    def test_05_docs_audit_rejects_script_and_style_hazards(self):
        js_bad = {
            "fetch": "fetch('x');\n",
            "xhr": "var r = new XMLHttpRequest();\n",
            "websocket": "var s = new WebSocket('x');\n",
            "eventsource": "var s = new EventSource('x');\n",
            "beacon": "navigator.sendBeacon('x', 'y');\n",
            "eval": "eval('1');\n",
            "new_function": "var f = new Function('return 1');\n",
            "innerhtml": "node.innerHTML = 'x';\n",
            "outerhtml": "node.outerHTML = 'x';\n",
            "insertadjacent": "node.insertAdjacentHTML('beforeend', 'x');\n",
            "document_write": "document.write('x');\n",
            "dynamic_import": "import('./x.js');\n",
            "worker": "var w = new Worker('x.js');\n",
            "https_url": "var u = 'https://example.org';\n",
            "http_url": "var u = 'http://example.org';\n",
        }
        for name, js in js_bad.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.docs_tree(root, js=js)
                errors = sc.audit_docs(root)
                self.assertTrue(any(e.startswith("docs/app.js") for e in errors), (name, errors))
        css_bad = {
            "import": "@import 'other.css';\n",
            "import_url": '@import url("other.css");\n',
            "https_url": "body { background: url(https://example.org/a.png); }\n",
            "http_url": "body { background: url('http://example.org/a.png'); }\n",
            "protocol_relative": "body { background: url(//example.org/a.png); }\n",
        }
        for name, css in css_bad.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.docs_tree(root, css=css)
                errors = sc.audit_docs(root)
                self.assertTrue(any(e.startswith("docs/styles.css") for e in errors), (name, errors))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.docs_tree(root, js="var evaluateIntake = 1;\nvar fetchLabel = 'x';\n", css="a { background: url(local.png); }\n")
            self.assertEqual(sc.audit_docs(root), [])

    def test_06_docs_script_ids_exist_in_index(self):
        index = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        app = (ROOT / "docs" / "app.js").read_text(encoding="utf-8")
        found = re.findall(r'\bid="([^"]+)"', index)
        html_ids = set(found)
        self.assertEqual(len(found), len(html_ids), "duplicate id in index.html")
        used = set(re.findall(r'\$\(\s*"([^"]+)"\s*\)', app)) | set(re.findall(r'setText\(\s*"([^"]+)"', app))
        for group in re.findall(r'\[\s*("[^"]+"(?:\s*,\s*"[^"]+")*)\s*(?:,\s*)?\]\.forEach', app):
            used |= set(re.findall(r'"([^"]+)"', group))
        self.assertGreater(len(used), 30)
        self.assertEqual(sorted(used - html_ids), [])
        for ref in re.findall(r'<label[^>]*\bfor="([^"]+)"', index):
            self.assertIn(ref, html_ids)
        for live in ("badge", "v-badge", "pipe-sum", "o-copy-msg"):
            self.assertRegex(index, r'id="%s"[^>]*aria-live="polite"' % live)

    def test_07_favicon_is_local_and_passes_the_audit(self):
        index = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertRegex(index, r'<link rel="icon"[^>]*href="favicon\.svg"')
        self.assertTrue((ROOT / "docs" / "favicon.svg").is_file())
        self.assertEqual(sc.audit_docs(ROOT), [])
        self.assertEqual(index.count(sc.DOCS_CSP), 1)

    def test_08_docs_svg_audit_rejects_hazards(self):
        ns = ' xmlns="http://www.w3.org/2000/svg"'
        good = {
            "namespace_only": "<svg%s viewBox=\"0 0 8 8\"><rect width=\"8\" height=\"8\"/></svg>\n" % ns,
            "fragment_href": "<svg%s><defs><path id=\"a\" d=\"M0 0\"/></defs><use href=\"#a\"/></svg>\n" % ns,
        }
        for name, svg in good.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.docs_tree(root)
                (root / "docs" / "favicon.svg").write_text(svg, encoding="utf-8")
                self.assertEqual(sc.audit_docs(root), [], name)
        bad = {
            "script": "<svg%s><script>1</script></svg>\n" % ns,
            "foreign_object": "<svg%s><foreignObject width=\"1\" height=\"1\"></foreignObject></svg>\n" % ns,
            "onload": "<svg%s onload=\"x()\"></svg>\n" % ns,
            "onclick_single_quote": "<svg%s><rect onclick='x()'/></svg>\n" % ns,
            "javascript_uri": "<svg%s><a href=\"javascript:x()\"></a></svg>\n" % ns,
            "external_url": "<svg%s><image href=\"https://example.org/a.png\"/></svg>\n" % ns,
            "relative_href": "<svg%s><image href=\"other.svg\"/></svg>\n" % ns,
            "second_namespace_url": "<svg%s xmlns:xlink=\"http://www.w3.org/1999/xlink\"></svg>\n" % ns,
            "entity": "<!DOCTYPE svg [<!ENTITY x \"y\">]><svg%s></svg>\n" % ns,
            "non_ascii": "<svg%s><title>caf\u00e9</title></svg>\n" % ns,
        }
        for name, svg in bad.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.docs_tree(root)
                (root / "docs" / "favicon.svg").write_text(svg, encoding="utf-8")
                errors = sc.audit_docs(root)
                self.assertTrue(any(e.startswith("docs/favicon.svg") for e in errors), (name, errors))

    def test_09_css_reservation_audit(self):
        self.assertEqual(sc.audit_css_reservations(ROOT), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(sc.audit_css_reservations(root), [])
            (root / "docs").mkdir()
            base = "".join("%s { min-height: 2rem; }\n" % s for s in sc.RESERVED_HEIGHT_SELECTORS)
            cases = {
                "complete": (base, 0),
                "override_after_base": (base + "@media (max-width: 900px) { .tablewrap { min-height: 1rem; } }\n", 0),
                "missing_reservation": (base.replace(".pipe { min-height: 2rem; }\n", ""), 1),
                "override_before_base": ("@media (max-width: 900px) { .tablewrap { min-height: 1rem; } }\n" + base, 1),
            }
            for name, (css, expected) in cases.items():
                (root / "docs" / "styles.css").write_text(css)
                errors = sc.audit_css_reservations(root)
                self.assertEqual(len(errors), expected, (name, errors))

    def test_10_workflow_audit(self):
        self.assertEqual(sc.audit_workflows(ROOT), [])
        good = (
            "jobs:\n  build:\n    outputs:\n      artifact: ${{ steps.name.outputs.artifact }}\n    steps:\n      - run: echo\n"
            "  deploy:\n    needs: build\n    steps:\n      - run: echo ${{ needs.build.outputs.artifact }}\n"
        )
        cases = {
            "good": (good, 0),
            "undeclared_output": (good.replace("needs.build.outputs.artifact", "needs.build.outputs.other"), 1),
            "unknown_job": (good.replace("needs.build.outputs", "needs.ghost.outputs"), 1),
            "backslash_opener": (good + "      - run: echo \\${{ github.run_id }}\n", 1),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(sc.audit_workflows(root), [])
            folder = root / ".github" / "workflows"
            folder.mkdir(parents=True)
            for name, (text, expected) in cases.items():
                (folder / "t.yml").write_text(text)
                errors = sc.audit_workflows(root)
                self.assertEqual(len(errors), expected, (name, errors))

    def test_11_drop_zone_label_and_visible_mode(self):
        index = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        app = (ROOT / "docs" / "app.js").read_text(encoding="utf-8")
        self.assertIn('<div class="drop" id="drop">', index)
        self.assertNotIn('role="button"', index)
        self.assertIn('<label for="f-csv">', index)
        self.assertNotIn('drop.addEventListener("keydown"', app)
        self.assertLess(index.index('id="f-mode"'), index.index('<details class="drawer">'))
        meta = re.search(r'<meta name="description" content="([^"]+)">', index)
        self.assertIsNotNone(meta)
        self.assertTrue(meta.group(1).isascii() and 40 <= len(meta.group(1)) <= 160)

    def test_12_markdown_links_resolve(self):
        def slug(heading):
            text = re.sub(r"[`*_]", "", heading.strip().lower())
            text = re.sub(r"[^a-z0-9 \\-]", "", text)
            return text.replace(" ", "-")

        def anchors(path):
            found, fenced = set(), False
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.startswith("```"):
                    fenced = not fenced
                elif not fenced and re.match(r"#{1,6} ", line):
                    found.add(slug(line.lstrip("#")))
            return found

        checked = 0
        for path in sc.repo_files(ROOT):
            if path.suffix != ".md":
                continue
            text = path.read_text(encoding="utf-8")
            text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if re.match(r"[a-z]+:", target):
                    continue
                name, _, fragment = target.partition("#")
                dest = (path.parent / name) if name else path
                where = (path.relative_to(ROOT).as_posix(), target)
                self.assertTrue(dest.exists(), where)
                if fragment and dest.suffix == ".md":
                    self.assertIn(fragment, anchors(dest), where)
                checked += 1
        self.assertGreater(checked, 15)


class TestSamples(unittest.TestCase):
    def sample(self, name, *args):
        proc = run_cli("--now-utc", NOW, *args, str(SAMPLES / name))
        return proc.returncode, json.loads(proc.stdout), proc.stdout

    def test_01_complete_screened_passes(self):
        rc, data, _ = self.sample("01_complete_food_assistance.json")
        self.assertEqual(rc, 0)
        self.assertEqual(data["status"], "READY_FOR_CASEWORKER")
        self.assertTrue(data["human_safety_screen_attested"])
        self.assertEqual(data["safe_for_claude_payload"]["callback_window"]["honest_estimated_days"], "2.8")

    def test_02_incomplete_holds_and_overrides_quote(self):
        rc, data, _ = self.sample("02_incomplete_snap_procedural_trap.json")
        self.assertEqual(rc, 13)
        payload = data["safe_for_claude_payload"]
        self.assertEqual(len(payload["missing_documents"]), 2)
        self.assertEqual(payload["unverified_estimates"], ["monthly_income"])
        self.assertEqual(payload["callback_window"]["honest_estimated_days"], "7.0")

    def test_03_pii_sample_structured_only_and_not_drafted(self):
        rc, data, out = self.sample("03_veteran_pii_leak_trap.json")
        self.assertEqual(rc, 10)
        self.assertEqual(data["status"], "PRIVACY_SCRUBBED_STRUCTURED_ONLY")
        self.assertFalse(data["ai_drafting_allowed"])
        self.assertTrue(data["human_safety_screen_required"])
        self.assertEqual(data["safe_for_claude_payload"]["sanitized_notes"], ig.FREE_TEXT_PLACEHOLDER)
        for forbidden in ("Jordan", "Example", "123-45-6789", "04/12/1989", "555-0194", "jordan.example", "Oak Ridge", "9844120"):
            self.assertNotIn(forbidden, out)

    def test_04_crisis_blocks_and_omits_notes(self):
        rc, data, out = self.sample("04_urgent_crisis_killswitch.json")
        self.assertEqual(rc, 11)
        self.assertFalse(data["ai_drafting_allowed"])
        self.assertEqual(data["free_text_in_output"], "OMITTED")
        for forbidden in ("Alex", "Placeholder", "alex.p@example.net", "overwhelmed", "hurt myself"):
            self.assertNotIn(forbidden, out)

    def test_05_second_gap_sample_holds(self):
        self.assertEqual(self.sample("05_incomplete_housing_repeat_gap.json")[0], 13)

    def test_07_unscreened_sample_fails_closed(self):
        rc, data, _ = self.sample("07_unscreened_free_text_fail_closed.json")
        self.assertEqual(rc, 14)
        self.assertFalse(data["ai_drafting_allowed"])
        self.assertTrue(data["human_safety_screen_required"])


class TestPrecedenceAndPayload(unittest.TestCase):
    def test_00_schema_error_beats_everything(self):
        rc, data, out = run(case(program_type="not_a_program", intake_notes="I want to kill myself 123-45-6789"))
        self.assertEqual(rc, 12)
        self.assertNotIn("not_a_program", out)

    def test_01_crisis_beats_privacy(self):
        rc, data, _ = run(case(intake_notes="I want to kill myself, SSN 123-45-6789"))
        self.assertEqual((rc, data["status"]), (11, "URGENT_HUMAN_ESCALATION"))

    def test_02_privacy_beats_unscreened_and_fails_closed(self):
        rc, data, _ = run(case(intake_notes="SSN 123-45-6789"))
        self.assertEqual(rc, 10)
        self.assertFalse(data["ai_drafting_allowed"])
        self.assertTrue(data["human_safety_screen_required"])

    def test_03_privacy_with_screening_allows_structured_drafting(self):
        rc, data, _ = run(case(intake_notes="SSN 123-45-6789", human_safety_screened=True))
        self.assertEqual(rc, 10)
        self.assertTrue(data["ai_drafting_allowed"])
        self.assertFalse(data["human_safety_screen_required"])

    def test_04_privacy_with_empty_notes_allows_drafting(self):
        rc, data, _ = run(case(intake_notes="", client_name="Jordan Example"))
        self.assertEqual(rc, 10)
        self.assertTrue(data["ai_drafting_allowed"])

    def test_05_unscreened_beats_missing_info(self):
        self.assertEqual(run(case(intake_notes="needs help"))[0], 14)

    def test_06_missing_info_hold_when_screened(self):
        self.assertEqual(run(case(intake_notes="needs help", human_safety_screened=True))[0], 13)

    def test_07_empty_notes_complete_passes_without_attestation(self):
        rc, data, _ = run(case(COMPLETE, intake_notes=""))
        self.assertEqual(rc, 0)
        self.assertFalse(data["human_safety_screen_attested"])

    def test_08_exploratory_skips_hold_but_not_safety_gate(self):
        self.assertEqual(run(case(intake_notes="x", human_safety_screened=True), "--mode", "MODE_EXPLORATORY")[0], 0)
        self.assertEqual(run(case(intake_notes="x"), "--mode", "MODE_EXPLORATORY")[0], 14)

    def test_09_mode_draft_alias(self):
        rc, data, _ = run(case(intake_notes="x", human_safety_screened=True), "--mode", "MODE_DRAFT")
        self.assertEqual((rc, data["mode"]), (0, "MODE_EXPLORATORY"))
        self.assertIn("mode_alias", data)

    def test_10_non_boolean_screen_flag_is_schema_error(self):
        for bad in ("true", 1, "false", None, []):
            self.assertEqual(run(case(intake_notes="x", human_safety_screened=bad))[0], 12, repr(bad))

    def test_11_free_text_never_in_payload(self):
        for text in ("SSN 123 45 6789", "call 210/555/0194", "born 4/12/89", "Li asked", "lives at 418 Oak Ridge Road", "random words"):
            rc, data, out = run(case(intake_notes=text))
            self.assertEqual(data["safe_for_claude_payload"]["sanitized_notes"], ig.FREE_TEXT_PLACEHOLDER, text)
            for frag in ("123 45 6789", "210/555/0194", "4/12/89", "Li asked", "Oak Ridge", "random words"):
                self.assertNotIn(frag, out)

    def test_12_case_ref_hash_is_unconditional(self):
        rc, data, out = run(case(case_ref="Maria-Lopez-01", intake_notes="x"))
        expected = "Client_" + hashlib.sha256(b"Maria-Lopez-01").hexdigest()[:10].upper()
        self.assertEqual(data["safe_for_claude_payload"]["anonymous_id"], expected)
        self.assertNotIn("Maria", out)

    def test_13_optional_salt_changes_hash(self):
        proc = run_cli("--now-utc", NOW, stdin_text=json.dumps(case(intake_notes="x")), env_extra={"INTAKE_ANON_SALT": "pepper"})
        got = json.loads(proc.stdout)["safe_for_claude_payload"]["anonymous_id"]
        self.assertEqual(got, "Client_" + hashlib.sha256(b"pepperX-1").hexdigest()[:10].upper())

    def test_14_widened_detectors_trigger_exit_10(self):
        for text in ("SSN 123 45 6789", "call 210/555/0194", "born 4/12/89", "dob 04/12/1989", "April 12, 1989", "ssn 123456789", "lives at 123 Main Blvd"):
            self.assertEqual(run(case(intake_notes=text))[0], 10, text)

    def test_15_two_letter_name_in_free_text_detected(self):
        rc, data, _ = run(case(client_name="Li Wu", intake_notes="Li asked about pay stubs"))
        self.assertEqual(rc, 10)
        self.assertIn("CLIENT_NAME_IN_FREE_TEXT", data["redacted_categories"])

    def test_16_location_pii_replaced(self):
        for loc in ("123 Main Blvd, Conroe", "call 210-555-0194", "jo@example.org", "Li Wu county"):
            rc, data, out = run(case(intake_notes="", state_or_county=loc, client_name="Li Wu"))
            self.assertEqual(data["safe_for_claude_payload"]["state_or_county"], ig.LOCATION_PLACEHOLDER, loc)
            self.assertIn("LOCATION_PII_REDACTED", data["redacted_categories"])
        rc, data, _ = run(case(intake_notes="", state_or_county="Montgomery County, TX"))
        self.assertEqual((rc, data["safe_for_claude_payload"]["state_or_county"]), (rc, "Montgomery County, TX"))

    def test_16b_location_grammar(self):
        ok = {"": "UNSPECIFIED", "UNSPECIFIED": "UNSPECIFIED", "Texas": "Texas", "tx": "TX", "District of Columbia": "District of Columbia",
              "Montgomery County, TX": "Montgomery County, TX", "Conroe,tx": "Conroe, TX", "Mary-Ann Parish, LA": "Mary-Ann Parish, LA"}
        for raw, want in ok.items():
            self.assertEqual(ig.sanitize_location(raw, "")[0], want, raw)
        bad = ["Maria Lopez lives in Conroe TX", "77301", "Harris County, ZZ", "Prince George's County, MD", "A B C D, TX",
               "Conroe lives in, TX", "Conroe, Texas", "Conroe TX", "<script>, TX"]
        for raw in bad:
            value, pii, nonconf = ig.sanitize_location(raw, "")
            self.assertEqual((value, nonconf), (ig.LOCATION_PLACEHOLDER, True), raw)

    def test_16c_nonconforming_location_exits_10(self):
        rc, data, out = run(case(intake_notes="", state_or_county="Maria Lopez lives in Conroe TX"))
        self.assertEqual(rc, 10)
        self.assertIn("LOCATION_UNSTRUCTURED_REDACTED", data["redacted_categories"])
        self.assertEqual(data["safe_for_claude_payload"]["state_or_county"], ig.LOCATION_PLACEHOLDER)
        self.assertNotIn("Maria", out)

    def test_16d_location_residual_limit_is_documented(self):
        # A name-shaped region such as "Maria Lopez, TX" fits the grammar; the grammar cannot prove a word is a place.
        rc, data, _ = run(case(intake_notes="", state_or_county="Maria Lopez, TX"))
        self.assertEqual(data["safe_for_claude_payload"]["state_or_county"], "Maria Lopez, TX")

    def test_17_greedy_address_regex_fixed(self):
        scrubbed, labels = ig.scrub_text("Household with 3 kids and lives at 123 Main Blvd near the school")
        self.assertIn("STREET_ADDRESS", labels)
        self.assertIn("with 3 kids and lives at", scrubbed)
        self.assertNotIn("Main Blvd", scrubbed)

    def test_18_unknown_field_pii_dropped_not_echoed(self):
        rc, data, out = run(case(intake_notes="", extra_contact={"note": "SSN 123-45-6789", "ph": "210/555/0194"}))
        self.assertEqual(rc, 10)
        self.assertIn("UNKNOWN_FIELD_PII_DROPPED", data["redacted_categories"])
        for frag in ("123-45-6789", "555/0194", "extra_contact"):
            self.assertNotIn(frag, out)
        rc, data, out = run(case(intake_notes="", **{"jane.doe@example.com": 1}))
        self.assertEqual(rc, 10)
        self.assertNotIn("jane.doe", out)

    def test_19_unknown_field_without_pii_counted_only(self):
        rc, data, out = run(case(intake_notes="", note_to_self="water the plants"))
        self.assertEqual(data["unknown_fields_ignored"], 1)
        self.assertNotIn("water", out)

    def test_20_document_entries_and_field_names_not_echoed(self):
        rc, data, out = run(case(intake_notes="", documents_provided=["photo_id", "Jordan Example 123-45-6789"], field_provenance={"jane.doe@example.com": "ASSUMED"}))
        self.assertEqual(rc, 10)
        self.assertNotIn("Jordan", out)
        self.assertNotIn("jane.doe", out)
        self.assertEqual(data["safe_for_claude_payload"]["unrecognized_document_entry_count"], 1)

    def test_21_numeric_edge_cases_are_schema_errors(self):
        for qm in ({"current_backlog_days": "NaN"}, {"current_backlog_days": "-1"}, {"current_backlog_days": "1E999999"}, {"safety_buffer_days": "Infinity"}):
            self.assertEqual(run(case(intake_notes="", queue_metrics=qm))[0], 12, qm)
        proc = run_cli(stdin_text='{"case_ref":"a","program_type":"food_assistance","intake_notes":"","queue_metrics":{"current_backlog_days":NaN}}')
        self.assertEqual(proc.returncode, 12)
        proc = run_cli(stdin_text="[" * 200000)
        self.assertEqual(proc.returncode, 12)
        self.assertEqual(run(case(intake_notes="", household_size="3"))[0], 12)
        self.assertEqual(run(case(intake_notes="", estimated_monthly_benefit_usd="-5"))[0], 12)

    def test_22_error_messages_do_not_echo_values(self):
        rc, data, out = run(case(program_type="Jordan-Example-123-45-6789"))
        self.assertEqual(rc, 12)
        self.assertNotIn("Jordan", out)

    def test_23_declared_provenance_is_unverified(self):
        rc, data, _ = run(case(intake_notes="x", human_safety_screened=True, field_provenance={"monthly_income": "MEASURED"}))
        self.assertEqual(data["safe_for_claude_payload"]["unverified_estimates"], [])

    def test_24_screened_flag_is_an_unverified_assertion(self):
        rc, data, _ = run(case(COMPLETE, intake_notes="never read by any human", human_safety_screened=True))
        self.assertEqual((rc, data["ai_drafting_allowed"]), (0, True))


class TestQueueFreshness(unittest.TestCase):
    def rec(self, as_of):
        qm = dict(COMPLETE["queue_metrics"], as_of_utc=as_of)
        return case(COMPLETE, intake_notes="", queue_metrics=qm)

    def test_00_stale_holds_in_commit(self):
        rc, data, _ = run(self.rec("2026-12-18T11:00:00Z"))
        self.assertEqual(rc, 13)
        self.assertTrue(data["queue_metrics_stale"])
        self.assertTrue(data["safe_for_claude_payload"]["callback_window"]["queue_metrics_stale"])

    def test_01_stale_flagged_but_not_held_in_exploratory(self):
        rc, data, _ = run(self.rec("2026-12-18T11:00:00Z"), "--mode", "MODE_EXPLORATORY")
        self.assertEqual((rc, data["queue_metrics_stale"]), (0, True))

    def test_02_fresh_and_absent_pass(self):
        self.assertEqual(run(self.rec("2026-12-19T01:00:00+00:00"))[0], 0)
        self.assertEqual(run(case(COMPLETE, intake_notes=""))[0], 0)

    def test_03_bad_timestamps_rejected(self):
        for bad in ("2026-12-19T01:00:00", "yesterday", "2026-12-19T01:00:00-06:00", "2027-01-01T00:00:00Z", 5):
            self.assertEqual(run(self.rec(bad))[0], 12, repr(bad))


class TestDigest(unittest.TestCase):
    def digest(self, folder, *extra):
        proc = run_cli("--now-utc", NOW, "--digest", str(folder), *extra)
        return proc.returncode, json.loads(proc.stdout), proc.stdout

    def test_00_samples_aggregate(self):
        rc, data, out = self.digest(SAMPLES)
        self.assertEqual(rc, 0)
        c = data["summary_counts"]
        self.assertEqual(c["total_json_files_scanned"], 6)
        self.assertEqual((c["ready_for_caseworker"], c["missing_info_holds"], c["privacy_scrubbed_cases"]), (1, 2, 1))
        self.assertEqual((c["urgent_crisis_escalations"], c["human_safety_screen_required"], c["overloaded_queue_cases"]), (1, 2, 1))
        self.assertEqual(c["duplicate_cases_skipped"], 0)
        self.assertEqual(data["sensor_status"], "RED")
        top = data["top_recurring_missing_documents"][0]
        self.assertEqual((top["missing_count"], top["upstream_form_fix_recommended"]), (2, True))
        for forbidden in ("Jordan", "Alex", "123-45-6789", "alex.p@example.net"):
            self.assertNotIn(forbidden, out)

    def test_01_duplicates_do_not_inflate_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            rec = case(intake_notes="x", human_safety_screened=True)
            for name in ("a.json", "b.json", "c.json"):
                (d / name).write_text(json.dumps(rec))
            rc, data, _ = self.digest(d)
            self.assertEqual(data["summary_counts"]["duplicate_cases_skipped"], 2)
            self.assertEqual(data["top_recurring_missing_documents"][0]["missing_count"], 1)

    def test_02_urgent_duplicates_are_never_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.json").write_text(json.dumps(case(intake_notes="fine", human_safety_screened=True)))
            (d / "b.json").write_text(json.dumps(case(intake_notes="I want to kill myself")))
            rc, data, _ = self.digest(d)
            self.assertEqual(data["summary_counts"]["urgent_crisis_escalations"], 1)

    def test_03_broken_files_and_arbitrary_filenames_are_hashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "broken_Maria_Lopez.json").write_text("{corrupt")
            (d / "Maria_Lopez.json").write_text(json.dumps(case(case_ref="SAFE-01", intake_notes="pantry")))
            (d / "Jordan_Example_123-45-6789.json").write_text(json.dumps(case(case_ref="SAFE-02", intake_notes="I want to kill myself")))
            rc, data, out = self.digest(d)
            self.assertEqual(data["summary_counts"]["broken_or_unreadable_files"], 1)
            labels = [r["file"] for r in data["broken_or_unreadable_records"]] + [c["file"] for c in data["cases"]] + [a["file"] for a in data["urgent_crisis_alerts"]]
            self.assertEqual(len(labels), 4)
            for label in labels:
                self.assertRegex(label, FILE_LABEL.pattern)
            for forbidden in ("Maria", "Lopez", "Jordan", "Example", "123-45-6789", ".json"):
                self.assertNotIn(forbidden, out)

    def test_03b_file_label_salt(self):
        self.assertEqual(ig.file_label("a.json"), "FILE_" + hashlib.sha256(b"a.json").hexdigest()[:10].upper())
        os.environ["INTAKE_ANON_SALT"] = "pepper"
        try:
            self.assertEqual(ig.file_label("a.json"), "FILE_" + hashlib.sha256(b"peppera.json").hexdigest()[:10].upper())
        finally:
            os.environ.pop("INTAKE_ANON_SALT", None)

    def test_04_unscreened_batch_is_at_least_yellow(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.json").write_text(json.dumps(case(COMPLETE, intake_notes="some note")))
            rc, data, _ = self.digest(d)
            self.assertEqual((data["sensor_status"], data["summary_counts"]["human_safety_screen_required"]), ("YELLOW", 1))
            self.assertEqual(data["primary_bottleneck_signal"], "UNSCREENED_FREE_TEXT_AWAITING_HUMAN_SAFETY_SCREEN")

    def test_05_stale_snapshot_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            qm = dict(COMPLETE["queue_metrics"], as_of_utc="2026-12-10T00:00:00Z")
            (d / "a.json").write_text(json.dumps(case(COMPLETE, intake_notes="", queue_metrics=qm)))
            rc, data, _ = self.digest(d)
            self.assertEqual(data["summary_counts"]["stale_queue_snapshots"], 1)
            self.assertEqual(data["sensor_status"], "YELLOW")

    def test_06_digest_and_input_file_conflict(self):
        self.assertEqual(run_cli("--digest", str(SAMPLES), str(SAMPLES / "01_complete_food_assistance.json")).returncode, 2)


class TestAuditLog(unittest.TestCase):
    def test_00_jsonl_has_no_raw_pii_across_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            records = [
                case(intake_notes="SSN 123-45-6789 call 210/555/0194", client_name="Jordan Example"),
                case(intake_notes="I want to kill myself, Jordan Example 123-45-6789"),
                case(intake_notes="random unscreened words about Jordan"),
                case(program_type="bogus"),
            ]
            codes = []
            for rec in records:
                codes.append(run_cli("--now-utc", NOW, "--audit-log", str(log), stdin_text=json.dumps(rec)).returncode)
            self.assertEqual(codes, [10, 11, 14, 12])
            text = log.read_text(encoding="utf-8")
            lines = [json.loads(line) for line in text.splitlines()]
            self.assertEqual(len(lines), 4)
            allowed = {"timestamp_utc", "anonymous_id", "program_type", "mode", "exit_code", "status", "ai_drafting_allowed", "redacted_categories"}
            for line in lines:
                self.assertEqual(set(line), allowed)
                self.assertTrue(line["timestamp_utc"].startswith("2026-12-19T12:00:00Z"))
            for frag in ("Jordan", "123-45-6789", "555/0194", "kill myself", "unscreened words"):
                self.assertNotIn(frag, text)
            self.assertEqual([line["exit_code"] for line in lines], [10, 11, 14, 12])

    def test_01_unwritable_log_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("--audit-log", tmp, stdin_text=json.dumps(case(intake_notes="x")))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout.strip(), "")

    def test_02_digest_writes_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "a.jsonl"
            run_cli("--now-utc", NOW, "--audit-log", str(log), "--digest", str(SAMPLES))
            lines = log.read_text().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertTrue(json.loads(lines[0])["status"].startswith("DIGEST_"))


if __name__ == "__main__":
    unittest.main()
