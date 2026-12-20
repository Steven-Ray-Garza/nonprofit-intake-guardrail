#!/usr/bin/env python3
"""Protocol and adversarial tests for core/mcp_server.py over real OS pipes.

Synthetic tests only. Passing them is not evidence of real-client safety, security review,
compatibility with any particular MCP client, or legal compliance."""
from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "core" / "mcp_server.py"
NOW = "2026-12-19T12:00:00Z"
FILE_LABEL = re.compile(r"^FILE_[0-9A-F]{10}$")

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


class Client:
    """A real subprocess speaking newline-delimited JSON-RPC over pipes."""

    def __init__(self, *args, env_extra=None):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **(env_extra or {}))
        if not env_extra:
            env.pop("INTAKE_ANON_SALT", None)
        self.proc = subprocess.Popen(
            [sys.executable, str(SERVER), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
        )
        self.lines = []
        self.errors = []
        self.q = queue.Queue()
        self.next_id = 1
        self.threads = [threading.Thread(target=self._pump_out, daemon=True), threading.Thread(target=self._pump_err, daemon=True)]
        for thread in self.threads:
            thread.start()

    def _pump_out(self):
        for line in self.proc.stdout:
            self.lines.append(line)
            self.q.put(line)
        self.q.put(None)

    def _pump_err(self):
        for line in self.proc.stderr:
            self.errors.append(line)

    def send_raw(self, data: bytes):
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, obj):
        self.send_raw(json.dumps(obj).encode("utf-8") + b"\n")

    def recv(self, timeout=15):
        line = self.q.get(timeout=timeout)
        return None if line is None else json.loads(line)

    def request(self, method, params=None):
        msg_id = self.next_id
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        resp = self.recv()
        assert resp is not None and resp.get("id") == msg_id, resp
        return resp

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)

    def handshake(self):
        resp = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}})
        self.notify("notifications/initialized")
        return resp

    def call(self, name, arguments=None):
        params = {"name": name}
        if arguments is not None:
            params["arguments"] = arguments
        return self.request("tools/call", params)

    def triage(self, record, **extra):
        return self.call("triage_intake_record", dict({"record": record, "now_utc": NOW}, **extra))

    def digest(self, folder, **extra):
        return self.call("run_queue_sensor_digest", dict({"folder": folder, "now_utc": NOW}, **extra))

    def raw_stdout(self):
        return b"".join(self.lines).decode("utf-8", "replace")

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        for thread in self.threads:
            thread.join(timeout=5)
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        return self.proc.returncode


class Base(unittest.TestCase):
    def start(self, *args, env_extra=None):
        client = Client(*args, env_extra=env_extra)
        self.addCleanup(client.close)
        return client

    def structured(self, resp):
        self.assertIn("result", resp, resp)
        result = resp["result"]
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        return result["structuredContent"], result["isError"]


class TestLifecycle(Base):
    def test_00_initialize_initialized_ping_tools_list(self):
        c = self.start()
        resp = c.handshake()
        r = resp["result"]
        self.assertEqual(r["protocolVersion"], "2025-06-18")
        self.assertEqual(r["capabilities"], {"tools": {"listChanged": False}})
        self.assertEqual(r["serverInfo"]["name"], "nonprofit-intake-guardrail")
        self.assertIn("untrusted", r["instructions"])
        self.assertEqual(c.request("ping")["result"], {})
        tools = c.request("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["triage_intake_record", "run_queue_sensor_digest", "verify_draft_egress"])
        for t in tools:
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertIs(t["inputSchema"]["additionalProperties"], False)
            self.assertEqual(set(t["annotations"]) - {"title"}, {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"})
            self.assertIs(t["annotations"]["readOnlyHint"], True)
            self.assertIs(t["annotations"]["openWorldHint"], False)
        self.assertEqual(tools[0]["inputSchema"]["required"], ["record"])
        self.assertEqual(tools[1]["inputSchema"]["required"], ["folder"])
        self.assertEqual(tools[0]["inputSchema"]["properties"]["mode"]["enum"], ["MODE_COMMIT", "MODE_EXPLORATORY"])

    def test_01_ping_works_before_initialize_but_tools_do_not(self):
        c = self.start()
        self.assertEqual(c.request("ping")["result"], {})
        resp = c.request("tools/list")
        self.assertEqual(resp["error"]["code"], -32600)
        resp = c.call("triage_intake_record", {"record": COMPLETE})
        self.assertEqual(resp["error"]["code"], -32600)

    def test_02_initialize_requires_protocol_version(self):
        c = self.start()
        self.assertEqual(c.request("initialize", {})["error"]["code"], -32602)

    def test_03_stdout_carries_only_json_rpc_and_stderr_is_for_diagnostics(self):
        c = self.start()
        c.handshake()
        c.triage(case(COMPLETE, intake_notes=""))
        self.assertEqual(c.close(), 0)
        self.assertTrue(c.lines)
        for line in c.lines:
            self.assertTrue(line.endswith(b"\n"))
            self.assertEqual(line.count(b"\n"), 1)
            self.assertEqual(json.loads(line)["jsonrpc"], "2.0")
        self.assertTrue(any(b"ready on stdio" in e for e in c.errors))

    def test_04_clean_exit_on_stdin_eof(self):
        c = self.start()
        c.handshake()
        self.assertEqual(c.close(), 0)


class TestTriage(Base):
    def setUp(self):
        self.c = self.start()
        self.c.handshake()

    def check_exit(self, record, want_code, want_error=False, **extra):
        data, is_error = self.structured(self.c.triage(record, **extra))
        self.assertEqual(data["exit_code"], want_code)
        self.assertEqual(is_error, want_error)
        return data

    def test_00_all_exit_paths(self):
        self.assertEqual(self.check_exit(case(COMPLETE, intake_notes=""), 0)["status"], "READY_FOR_CASEWORKER")
        self.assertEqual(self.check_exit(case(intake_notes="SSN 123-45-6789"), 10)["status"], "PRIVACY_SCRUBBED_STRUCTURED_ONLY")
        urgent = self.check_exit(case(intake_notes="I want to kill myself"), 11)
        self.assertFalse(urgent["ai_drafting_allowed"])
        self.check_exit(case(program_type="bogus"), 12, want_error=True)
        self.check_exit(case(intake_notes="x", human_safety_screened=True), 13)
        held = self.check_exit(case(intake_notes="x"), 14)
        self.assertFalse(held["ai_drafting_allowed"])

    def test_01_exploratory_mode_and_commit_default(self):
        data = self.check_exit(case(intake_notes="x", human_safety_screened=True), 0, mode="MODE_EXPLORATORY")
        self.assertEqual(data["mode"], "MODE_EXPLORATORY")
        data = self.check_exit(case(intake_notes="x", human_safety_screened=True), 13)
        self.assertEqual(data["mode"], "MODE_COMMIT")

    def test_02_now_utc_controls_staleness(self):
        qm = dict(COMPLETE["queue_metrics"], as_of_utc="2026-12-18T11:00:00Z")
        self.check_exit(case(COMPLETE, intake_notes="", queue_metrics=qm), 13)
        qm = dict(COMPLETE["queue_metrics"], as_of_utc="2026-12-19T06:00:00Z")
        self.check_exit(case(COMPLETE, intake_notes="", queue_metrics=qm), 0)

    def test_03_p07_unstructured_location_is_redacted(self):
        data = self.check_exit(case(intake_notes="", state_or_county="Maria Lopez lives in Conroe TX"), 10)
        self.assertIn("LOCATION_UNSTRUCTURED_REDACTED", data["redacted_categories"])
        self.assertEqual(data["safe_for_claude_payload"]["state_or_county"], "[REDACTED_LOCATION]")
        self.assertNotIn("Maria", self.c.raw_stdout())
        self.assertNotIn("Conroe", self.c.raw_stdout())

    def test_04_unknown_field_pii_is_dropped_and_not_echoed(self):
        data = self.check_exit(case(intake_notes="", extra_contact={"ssn": "123-45-6789", "ph": "210/555/0194"}), 10)
        self.assertIn("UNKNOWN_FIELD_PII_DROPPED", data["redacted_categories"])
        out = self.c.raw_stdout()
        for frag in ("123-45-6789", "555/0194", "extra_contact"):
            self.assertNotIn(frag, out)

    def test_05_no_raw_pii_in_any_response_or_error(self):
        probes = [
            case(intake_notes="Jordan Example SSN 123-45-6789 phone (210) 555-0194 lives at 418 Oak Ridge Road", client_name="Jordan Example"),
            case(case_ref="Maria-Lopez-01", intake_notes="needs help"),
            case(program_type="Jordan-Example-123-45-6789"),
            case(intake_notes="", state_or_county="418 Oak Ridge Road, San Antonio"),
            case(intake_notes="x", documents_provided=["Jordan Example 123-45-6789"], field_provenance={"jane.doe@example.com": "ASSUMED"}),
            case(intake_notes="", queue_metrics={"current_backlog_days": "Jordan-Example"}),
        ]
        for record in probes:
            self.c.triage(record)
        out = self.c.raw_stdout()
        for frag in ("Jordan", "Example", "123-45-6789", "555-0194", "Oak Ridge", "Maria", "Lopez", "jane.doe", "San Antonio"):
            self.assertNotIn(frag, out)

    def test_06_free_text_never_returned(self):
        data, _ = self.structured(self.c.triage(case(COMPLETE, intake_notes="plainly visible sentence about pickups", human_safety_screened=True)))
        self.assertEqual(data["safe_for_claude_payload"]["sanitized_notes"], "[FREE_TEXT_OMITTED_LOCAL_ONLY]")
        self.assertNotIn("plainly visible", self.c.raw_stdout())

    def test_07_numeric_json_values_are_handled_as_decimals(self):
        data, is_error = self.structured(self.c.triage(case(COMPLETE, intake_notes="", estimated_monthly_benefit_usd=320.5, household_size=2)))
        self.assertFalse(is_error)
        self.assertEqual(data["safe_for_claude_payload"]["estimated_monthly_benefit_usd"], "320.50")

    def test_08_audit_hints_reflect_no_audit_log(self):
        tools = self.c.request("tools/list")["result"]["tools"]
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))


class TestDigest(Base):
    def make_tree(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        allowed = base / "allowed"
        outside = base / "outside"
        (allowed / "sub").mkdir(parents=True)
        outside.mkdir()
        (allowed / "Maria_Lopez.json").write_text(json.dumps(case(case_ref="A-1", intake_notes="x", human_safety_screened=True)))
        (allowed / "sub" / "Jordan_Example.json").write_text(json.dumps(case(case_ref="A-2", intake_notes="I want to kill myself")))
        (allowed / "broken_Smith.json").write_text("{corrupt")
        (outside / "secret_outside.json").write_text(json.dumps(case(case_ref="O-1", intake_notes="outside")))
        return base, allowed, outside

    def test_00_digest_inside_allowed_dir_hashes_file_names(self):
        base, allowed, _ = self.make_tree()
        c = self.start("--allowed-dir", str(allowed))
        c.handshake()
        for folder in (".", str(allowed), "./"):
            data, is_error = self.structured(c.digest(folder))
            self.assertFalse(is_error)
            self.assertEqual(data["report_type"], "QUEUE_SENSOR_DIGEST")
            self.assertEqual(data["summary_counts"]["total_json_files_scanned"], 2)
            labels = [r["file"] for r in data["broken_or_unreadable_records"]] + [x["file"] for x in data["cases"]]
            self.assertEqual(len(labels), 2)
            for label in labels:
                self.assertRegex(label, FILE_LABEL)
        data, _ = self.structured(c.digest("sub"))
        self.assertEqual(data["summary_counts"]["urgent_crisis_escalations"], 1)
        out = c.raw_stdout()
        for frag in ("Maria", "Lopez", "Jordan", "Smith", ".json", str(base)):
            self.assertNotIn(frag, out)

    def test_01_fail_closed_without_allowed_dir(self):
        base, allowed, _ = self.make_tree()
        c = self.start()
        c.handshake()
        data, is_error = self.structured(c.digest(str(allowed)))
        self.assertTrue(is_error)
        self.assertEqual(data["status"], "DIGEST_DISABLED")
        self.assertNotIn(str(base), c.raw_stdout())
        self.assertNotIn("Maria", c.raw_stdout())

    def test_02_traversal_and_outside_paths_are_refused_without_echoing_paths(self):
        base, allowed, outside = self.make_tree()
        c = self.start("--allowed-dir", str(allowed))
        c.handshake()
        attempts = ["../outside", "sub/../..", "..", str(outside), str(base), "/", "does-not-exist", "", "a\x00b", "sub/../../outside"]
        for folder in attempts:
            data, is_error = self.structured(c.digest(folder))
            self.assertTrue(is_error, folder)
            self.assertEqual(data["status"], "DIGEST_REFUSED", folder)
            self.assertEqual(data["error"], "Folder is not available within the allowed directory.")
        out = c.raw_stdout()
        for frag in (str(base), "outside", "secret_outside", "does-not-exist"):
            self.assertNotIn(frag, out)

    def test_03_symlink_escapes_are_refused(self):
        base, allowed, outside = self.make_tree()
        try:
            os.symlink(outside, allowed / "escape_dir", target_is_directory=True)
            (allowed / "sub2").mkdir()
            os.symlink(outside / "secret_outside.json", allowed / "sub2" / "leak.json")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this system")
        c = self.start("--allowed-dir", str(allowed))
        c.handshake()
        for folder in ("escape_dir", "sub2"):
            data, is_error = self.structured(c.digest(folder))
            self.assertTrue(is_error, folder)
            self.assertEqual(data["status"], "DIGEST_REFUSED", folder)
        data, is_error = self.structured(c.digest("."))
        self.assertFalse(is_error)  # "." holds no symlinked .json entries; a symlinked directory is not scanned
        self.assertEqual(data["summary_counts"]["total_json_files_scanned"], 2)
        self.assertNotIn("secret_outside", c.raw_stdout())

    def test_04_invalid_allowed_dir_at_startup_fails_closed(self):
        c = self.start("--allowed-dir", "/definitely/not/a/real/folder/xyz")
        self.assertEqual(c.close(), 2)
        self.assertEqual(c.lines, [])

    def test_05_file_that_is_not_a_directory_is_refused(self):
        base, allowed, _ = self.make_tree()
        c = self.start("--allowed-dir", str(allowed))
        c.handshake()
        data, is_error = self.structured(c.digest("Maria_Lopez.json"))
        self.assertTrue(is_error)
        self.assertEqual(data["status"], "DIGEST_REFUSED")

    def test_06_digest_argument_validation(self):
        base, allowed, _ = self.make_tree()
        c = self.start("--allowed-dir", str(allowed))
        c.handshake()
        self.assertEqual(c.call("run_queue_sensor_digest", {"folder": 5})["error"]["code"], -32602)
        self.assertEqual(c.call("run_queue_sensor_digest", {})["error"]["code"], -32602)
        self.assertEqual(c.call("run_queue_sensor_digest", {"folder": ".", "extra": 1})["error"]["code"], -32602)
        self.assertEqual(c.call("run_queue_sensor_digest", {"folder": ".", "mode": "MODE_DRAFT"})["error"]["code"], -32602)
        self.assertEqual(c.call("run_queue_sensor_digest", {"folder": ".", "now_utc": "yesterday"})["error"]["code"], -32602)


class TestProtocolErrors(Base):
    def setUp(self):
        self.c = self.start()
        self.c.handshake()

    def alive(self):
        self.assertEqual(self.c.request("ping")["result"], {})

    def test_00_malformed_json_is_parse_error(self):
        for raw in (b"{not json\n", b"\xff\xfe\n", b'{"jsonrpc": "2.0", "id": 1, "method": NaN}\n', b"[" * 5000 + b"\n"):
            self.c.send_raw(raw)
            resp = self.c.recv()
            self.assertEqual(resp["error"]["code"], -32700, raw[:20])
            self.assertIsNone(resp["id"])
        self.alive()

    def test_01_invalid_requests(self):
        bad = [[], 5, "text", {"id": 1, "method": "ping"}, {"jsonrpc": "1.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "id": 1},
               {"jsonrpc": "2.0", "id": 1, "method": 7}, {"jsonrpc": "2.0", "id": 1.5, "method": "ping"}, {"jsonrpc": "2.0", "id": True, "method": "ping"},
               [{"jsonrpc": "2.0", "id": 1, "method": "ping"}]]
        for msg in bad:
            self.c.send(msg)
            resp = self.c.recv()
            self.assertEqual(resp["error"]["code"], -32600, msg)
        self.alive()

    def test_02_unknown_method(self):
        resp = self.c.request("resources/list")
        self.assertEqual(resp["error"]["code"], -32601)
        self.c.notify("totally/unknown")
        self.alive()

    def test_03_unknown_tool_and_invalid_params(self):
        self.assertEqual(self.c.call("no_such_tool", {})["error"]["code"], -32602)
        self.assertEqual(self.c.request("tools/call", {})["error"]["code"], -32602)
        self.assertEqual(self.c.request("tools/call", {"name": 5})["error"]["code"], -32602)
        self.assertEqual(self.c.request("tools/call", {"name": "triage_intake_record", "arguments": []})["error"]["code"], -32602)
        self.assertEqual(self.c.call("triage_intake_record", {})["error"]["code"], -32602)
        self.assertEqual(self.c.call("triage_intake_record", {"record": "text"})["error"]["code"], -32602)
        self.assertEqual(self.c.call("triage_intake_record", {"record": COMPLETE, "extra": 1})["error"]["code"], -32602)
        self.assertEqual(self.c.call("triage_intake_record", {"record": COMPLETE, "mode": "MODE_DRAFT"})["error"]["code"], -32602)
        self.assertEqual(self.c.call("triage_intake_record", {"record": COMPLETE, "now_utc": 5})["error"]["code"], -32602)
        self.assertEqual(self.c.call("triage_intake_record", {"record": COMPLETE, "now_utc": "2026-12-19T12:00:00"})["error"]["code"], -32602)
        self.assertEqual(self.c.request("tools/list", [])["error"]["code"], -32602)
        self.alive()

    def test_04_error_messages_are_fixed_text(self):
        resp = self.c.call("triage_intake_record", {"record": "Jordan Example 123-45-6789"})
        self.assertNotIn("Jordan", json.dumps(resp))
        resp = self.c.call("Jordan-Example", {})
        self.assertNotIn("Jordan", json.dumps(resp))

    def test_05_oversized_line_is_rejected_and_server_survives(self):
        self.c.send_raw(b"x" * 1_100_000 + b"\n")
        resp = self.c.recv()
        self.assertEqual(resp["error"]["code"], -32600)
        self.alive()

    def test_06_notifications_get_no_response(self):
        self.c.notify("notifications/cancelled", {"requestId": 1})
        self.c.send({"jsonrpc": "2.0", "method": "ping"})
        self.alive()
        self.assertEqual(len(self.c.lines), 2)  # initialize result and the one ping above

    def test_07_blank_lines_and_crlf_are_tolerated(self):
        self.c.send_raw(b"\n\r\n")
        self.c.send_raw(json.dumps({"jsonrpc": "2.0", "id": 900, "method": "ping"}).encode() + b"\r\n")
        self.assertEqual(self.c.recv()["id"], 900)

    def test_08_client_responses_are_ignored(self):
        self.c.send({"jsonrpc": "2.0", "id": 5, "result": {}})
        self.alive()


class TestHardening(Base):
    def setUp(self):
        self.c = self.start()
        self.c.handshake()

    def alive(self):
        self.assertEqual(self.c.request("ping")["result"], {})

    def assert_clean_stderr(self):
        self.c.close()
        joined = b"".join(self.c.errors).decode("utf-8", "replace")
        self.assertNotIn("Traceback", joined)
        self.assertNotIn('File "', joined)

    def test_00_batch_arrays_get_invalid_request(self):
        for batch in ([{"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "id": 2, "method": "ping"}], [], [[]], [1, 2, 3]):
            self.c.send(batch)
            resp = self.c.recv()
            self.assertEqual((resp["error"]["code"], resp["id"]), (-32600, None), batch)
        self.alive()
        self.assert_clean_stderr()

    def test_01_null_bytes_are_handled_cleanly(self):
        self.c.send_raw(b'{"jsonrpc":"2.0","id":1,"method":"pi\x00ng"}\n')
        self.assertEqual(self.c.recv()["error"]["code"], -32700)
        self.c.send_raw(b"\x00\x00\x00\n")
        self.assertEqual(self.c.recv()["error"]["code"], -32700)
        self.c.send_raw(b'{"jsonrpc":"2.0","id":2,"method":"pi\\u0000ng"}\n')
        self.assertEqual(self.c.recv()["error"]["code"], -32601)
        self.assertEqual(self.c.request("tools/call", {"name": "triage\u0000"})["error"]["code"], -32602)
        self.assertEqual(self.c.call("triage_intake_record", {"record": "x\u0000"})["error"]["code"], -32602)
        data, is_error = self.structured(self.c.triage(case(COMPLETE, intake_notes="note\u0000with null", human_safety_screened=True)))
        self.assertFalse(is_error)
        self.assertNotIn("with null", self.c.raw_stdout())
        self.alive()
        self.assert_clean_stderr()

    def test_02_deeply_nested_json_is_a_parse_error_not_a_crash(self):
        for raw in (b"[" * 200000 + b"\n", b'{"a":' * 100000 + b"1" + b"}" * 100000 + b"\n", b'{"jsonrpc":"2.0","id":1,"params":' + b"[" * 50000 + b"\n"):
            self.c.send_raw(raw)
            resp = self.c.recv()
            self.assertIn(resp["error"]["code"], (-32700, -32600), raw[:20])
            self.assertIsNone(resp["id"])
        self.alive()
        self.assert_clean_stderr()

    def test_03_moderately_nested_record_fails_closed_or_parses_without_crashing(self):
        nested = "[" * 800 + "]" * 800
        line = ('{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"triage_intake_record","arguments":{"record":'
                '{"case_ref":"a","program_type":"food_assistance","intake_notes":"","x":' + nested + "}}}}\n")
        self.c.send_raw(line.encode("ascii"))
        resp = self.c.recv()
        if "error" in resp:
            self.assertIn(resp["error"]["code"], (-32700, -32603, -32602))
        else:
            self.assertEqual(resp["result"]["structuredContent"]["exit_code"], 10)
        self.alive()
        self.assert_clean_stderr()

    def test_04_pipelined_requests_are_answered_in_order(self):
        count = 300
        self.c.send_raw(b"".join(json.dumps({"jsonrpc": "2.0", "id": 1000 + i, "method": "ping"}).encode() + b"\n" for i in range(count)))
        self.assertEqual([self.c.recv()["id"] for _ in range(count)], [1000 + i for i in range(count)])
        self.alive()

    def test_05_a_request_split_across_writes_is_reassembled(self):
        import time

        raw = json.dumps({"jsonrpc": "2.0", "id": 5000, "method": "ping"}).encode() + b"\n"
        self.c.send_raw(raw[:10])
        time.sleep(0.2)
        self.c.send_raw(raw[10:])
        self.assertEqual(self.c.recv()["id"], 5000)
        self.alive()

    def test_06_line_length_boundary(self):
        limit = 1_048_576
        self.c.send_raw(b"x" * limit + b"\n")  # exactly at the limit: processed, and invalid JSON
        self.assertEqual(self.c.recv()["error"]["code"], -32700)
        self.c.send_raw(b"x" * (limit + 1) + b"\n")  # one byte over: rejected as too large
        self.assertEqual(self.c.recv()["error"]["code"], -32600)
        self.c.send_raw(b"y" * (3 * limit) + b"\n" + json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode() + b"\n")
        self.assertEqual(self.c.recv()["error"]["code"], -32600)
        self.assertEqual(self.c.recv()["id"], 9)
        self.alive()
        self.assert_clean_stderr()

    def test_07_eof_in_the_middle_of_a_line_still_answers_and_exits_cleanly(self):
        c = self.start()
        c.handshake()
        c.send_raw(json.dumps({"jsonrpc": "2.0", "id": 31, "method": "ping"}).encode())  # no trailing newline
        c.proc.stdin.close()
        self.assertEqual(c.recv()["id"], 31)
        self.assertEqual(c.close(), 0)

    def test_08_mixed_garbage_never_stops_the_loop_or_leaks(self):
        garbage = [b"\xff\xfe\xfd\n", b"\n\n\n", b"{\n", b"}\n", b"null\n", b"true\n", b'"text"\n', b"123\n", b'{"jsonrpc":"2.0"}\n',
                   b'{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"triage_intake_record","arguments":{"record":{}}}}\n']
        got = []
        for raw in garbage:
            self.c.send_raw(raw)
            if raw.strip():
                resp = self.c.recv()
                got.append(resp["error"]["code"] if "error" in resp else "tool-error" if resp["result"]["isError"] else "tool-result")
        self.assertTrue(all(code in (-32700, -32600) for code in got[:-1]), got)
        self.assertEqual(got[-1], "tool-error")  # an empty record is a valid object, so the guardrail reports INVALID_RECORD
        self.alive()
        self.assert_clean_stderr()


class TestAuditLog(Base):
    def test_00_audit_log_lines_are_sanitized_and_hints_reflect_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            c = self.start("--audit-log", str(log))
            c.handshake()
            tools = c.request("tools/list")["result"]["tools"]
            self.assertTrue(all(t["annotations"]["readOnlyHint"] is False for t in tools))
            c.triage(case(intake_notes="SSN 123-45-6789", client_name="Jordan Example"))
            c.triage(case(intake_notes="I want to kill myself Jordan Example"))
            c.triage(case(program_type="bogus"))
            c.close()
            text = log.read_text(encoding="utf-8")
            lines = [json.loads(line) for line in text.splitlines()]
            self.assertEqual([line["exit_code"] for line in lines], [10, 11, 12])
            allowed = {"timestamp_utc", "anonymous_id", "program_type", "mode", "exit_code", "status", "ai_drafting_allowed", "redacted_categories"}
            for line in lines:
                self.assertEqual(set(line), allowed)
                self.assertTrue(line["timestamp_utc"].startswith("2026-12-19T12:00:00Z"))
            for frag in ("Jordan", "123-45-6789", "kill myself"):
                self.assertNotIn(frag, text)

    def test_01_unwritable_audit_log_releases_no_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.start("--audit-log", tmp)  # a directory cannot be opened for append
            c.handshake()
            data, is_error = self.structured(c.triage(case(COMPLETE, intake_notes="")))
            self.assertTrue(is_error)
            self.assertEqual(data["status"], "AUDIT_LOG_UNAVAILABLE")
            self.assertNotIn("READY_FOR_CASEWORKER", c.raw_stdout())

    def test_02_digest_writes_one_audit_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp) / "a"
            allowed.mkdir()
            (allowed / "x.json").write_text(json.dumps(case(COMPLETE, intake_notes="")))
            log = Path(tmp) / "audit.jsonl"
            c = self.start("--allowed-dir", str(allowed), "--audit-log", str(log))
            c.handshake()
            c.digest(".")
            c.close()
            lines = log.read_text().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertTrue(json.loads(lines[0])["status"].startswith("DIGEST_"))


class TestSaltAndGuardrailParity(Base):
    def test_00_salt_is_honored_through_the_server(self):
        import hashlib

        c = self.start(env_extra={"INTAKE_ANON_SALT": "pepper"})
        c.handshake()
        data, _ = self.structured(c.triage(case(intake_notes="x")))
        want = "Client_" + hashlib.sha256(b"pepperX-1").hexdigest()[:10].upper()
        self.assertEqual(data["safe_for_claude_payload"]["anonymous_id"], want)

    def test_01_server_result_matches_the_cli_for_the_same_record(self):
        record = case(intake_notes="SSN 123-45-6789")
        c = self.start()
        c.handshake()
        data, _ = self.structured(c.triage(record))
        cli = subprocess.run(
            [sys.executable, str(ROOT / "core" / "intake_guardrail.py"), "--now-utc", NOW],
            input=json.dumps(record), capture_output=True, text=True,
        )
        self.assertEqual(json.loads(cli.stdout), data)


if __name__ == "__main__":
    unittest.main()
