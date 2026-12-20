#!/usr/bin/env python3
"""Local stdio MCP server wrapping core/intake_guardrail.py (v1.2.1 semantics).

Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout, protocol revision 2025-06-18.
Nothing but JSON-RPC messages is ever written to stdout; diagnostics go to stderr only.

Security posture (what this file does and does not establish):
  - Standard library only; no network, subprocess, or dynamic-execution constructs. This is enforced by a
    static audit (safety_check.py), which is not a sandbox.
  - Three tools. None writes anywhere except the optional audit log named at startup.
  - triage_intake_record returns only the sanitized structured response of the guardrail. Free text and
    unknown fields are never echoed. Error messages are fixed text.
  - verify_draft_egress wraps core/draft_verifier.py. Its output carries rule codes and counts only, never the
    draft, the staff brief, or any matched text.
  - run_queue_sensor_digest is disabled unless the server was started with --allowed-dir. Targets are
    resolved with symlinks followed and must lie inside that directory.
  - MCP tool annotations (readOnlyHint and the others) are HINTS. The MCP specification says clients must
    treat them as untrusted unless they come from a trusted server. They are NOT security controls here;
    the controls are the code paths above. A client or reviewer should not rely on the hints.
  - Folder confinement checks and the later read are separate steps (time-of-check/time-of-use), and
    a local user who can modify the allowed directory while the server runs can race them.
  - The server trusts its client process. It authenticates nobody.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import draft_verifier as dv  # noqa: E402
import intake_guardrail as ig  # noqa: E402

PROTOCOL_VERSION = "2025-06-18"
MAX_LINE_BYTES = 1_048_576
SERVER_NAME = "nonprofit-intake-guardrail"
MODES = ("MODE_COMMIT", "MODE_EXPLORATORY")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

INSTRUCTIONS = (
    "Local intake triage helper. Free text is never returned. Tool annotations are untrusted hints, "
    "not security controls. Only use a payload when ai_drafting_allowed is true. "
    "Never ask staff to paste raw client notes."
)


def _reject_constant(name: str) -> Any:
    raise ValueError("Non-finite JSON constant is not allowed")


class Server:
    def __init__(self, allowed_dir: Path | None, audit_path: Path | None) -> None:
        self.allowed_dir = allowed_dir
        self.audit_path = audit_path
        self.initialized = False

    # ---- tool metadata -------------------------------------------------
    def tool_definitions(self) -> list[dict[str, Any]]:
        read_only = self.audit_path is None  # an audit log makes the tools append to a file
        annotations = {
            "readOnlyHint": read_only,
            "destructiveHint": False,
            "idempotentHint": read_only,
            "openWorldHint": False,
        }
        mode_schema = {"type": "string", "enum": list(MODES), "default": "MODE_COMMIT"}
        now_schema = {"type": "string", "description": "Optional ISO-8601 UTC time (for deterministic tests)."}
        return [
            {
                "name": "triage_intake_record",
                "title": "Triage one intake record (structured-only output)",
                "description": (
                    "Runs the local intake guardrail on one record and returns only the sanitized structured "
                    "response. Free text is omitted. Do not use the result unless ai_drafting_allowed is true."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "record": {"type": "object", "description": "Intake record (see core/intake_record.schema.json)."},
                        "mode": mode_schema,
                        "now_utc": now_schema,
                    },
                    "required": ["record"],
                    "additionalProperties": False,
                },
                "annotations": dict(annotations, title="Triage one intake record"),
            },
            {
                "name": "run_queue_sensor_digest",
                "title": "Queue sensor digest for a folder of intake JSON files",
                "description": (
                    "Scans intake JSON files in a folder inside the server's allowed directory and returns a "
                    "PII-free digest with hashed file labels. Disabled unless the server started with --allowed-dir."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Folder inside the allowed directory (relative or absolute)."},
                        "mode": mode_schema,
                        "now_utc": now_schema,
                    },
                    "required": ["folder"],
                    "additionalProperties": False,
                },
                "annotations": dict(annotations, title="Queue sensor digest"),
            },
            {
                "name": "verify_draft_egress",
                "title": "Verify an AI draft before it leaves the organization",
                "description": (
                    "Runs six deterministic egress checks (promise drift, commitment language, currency fidelity, "
                    "placeholder integrity, readability, PII echo) on a draft and optional staff brief against a "
                    "safe_for_claude_payload. Returns rule codes and counts only. A pass does not replace human review."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "safe_for_claude_payload": {"type": "object", "description": "The payload from triage_intake_record, or the full triage result."},
                        "draft_text": {"type": "string", "description": "The AI-drafted client message."},
                        "staff_brief_text": {"type": "string", "description": "Optional short staff brief."},
                    },
                    "required": ["safe_for_claude_payload", "draft_text"],
                    "additionalProperties": False,
                },
                "annotations": dict(annotations, title="Verify draft egress"),
            },
        ]

    # ---- helpers -------------------------------------------------------
    @staticmethod
    def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _ok(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _tool_result(payload: dict[str, Any], is_error: bool) -> dict[str, Any]:
        text = json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str)
        return {"content": [{"type": "text", "text": text}], "structuredContent": payload, "isError": is_error}

    def _write_audit(self, line: dict[str, Any]) -> bool:
        if self.audit_path is None:
            return True
        try:
            ig.append_audit_line(self.audit_path, line)
        except OSError:
            return False
        return True

    @staticmethod
    def _parse_now(args: dict[str, Any]) -> datetime | None:
        raw = args.get("now_utc")
        if raw is None:
            return datetime.now(timezone.utc)
        try:
            return ig.parse_utc(raw, "now_utc")
        except ig.SchemaError:
            return None

    def _confine(self, folder: str) -> Path | None:
        allowed = self.allowed_dir
        if allowed is None or not folder or len(folder) > 4096 or "\x00" in folder:
            return None
        raw = Path(folder)
        if ".." in raw.parts:
            return None
        target = raw if raw.is_absolute() else allowed / raw
        try:
            resolved = target.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            return None
        if not resolved.is_dir() or (resolved != allowed and allowed not in resolved.parents):
            return None
        try:
            for entry in resolved.iterdir():
                if entry.suffix.lower() == ".json" and entry.is_symlink():
                    real = entry.resolve(strict=True)
                    if real != allowed and allowed not in real.parents:
                        return None
        except (OSError, RuntimeError, ValueError):
            return None
        return resolved

    # ---- tool implementations -------------------------------------------
    def _call_triage(self, msg_id: Any, args: dict[str, Any]) -> dict[str, Any]:
        if set(args) - {"record", "mode", "now_utc"} or not isinstance(args.get("record"), dict):
            return self._error(msg_id, INVALID_PARAMS, "Invalid tool arguments.")
        mode = args.get("mode", "MODE_COMMIT")
        if mode not in MODES:
            return self._error(msg_id, INVALID_PARAMS, "Invalid tool arguments.")
        now = self._parse_now(args)
        if now is None:
            return self._error(msg_id, INVALID_PARAMS, "Invalid tool arguments.")
        try:
            code, result = ig.evaluate_intake(args["record"], mode, now)
        except Exception:  # fail closed; never surface exception text, which could contain input
            return self._ok(msg_id, self._tool_result({"status": "INTERNAL_ERROR", "error": "Evaluation failed."}, True))
        if not self._write_audit(ig.audit_line_for(code, result, mode, now)):
            return self._ok(msg_id, self._tool_result({"status": "AUDIT_LOG_UNAVAILABLE", "error": "Audit log unavailable; no result released."}, True))
        return self._ok(msg_id, self._tool_result(result, code == ig.EXIT_SCHEMA_ERROR))

    def _call_digest(self, msg_id: Any, args: dict[str, Any]) -> dict[str, Any]:
        if set(args) - {"folder", "mode", "now_utc"} or not isinstance(args.get("folder"), str):
            return self._error(msg_id, INVALID_PARAMS, "Invalid tool arguments.")
        mode = args.get("mode", "MODE_COMMIT")
        if mode not in MODES:
            return self._error(msg_id, INVALID_PARAMS, "Invalid tool arguments.")
        now = self._parse_now(args)
        if now is None:
            return self._error(msg_id, INVALID_PARAMS, "Invalid tool arguments.")
        if self.allowed_dir is None:
            return self._ok(msg_id, self._tool_result({"status": "DIGEST_DISABLED", "error": "Digest is disabled: the server was started without --allowed-dir."}, True))
        folder = self._confine(args["folder"])
        if folder is None:
            return self._ok(msg_id, self._tool_result({"status": "DIGEST_REFUSED", "error": "Folder is not available within the allowed directory."}, True))
        try:
            digest = ig.generate_batch_digest(folder, mode, now)
        except Exception:
            return self._ok(msg_id, self._tool_result({"status": "INTERNAL_ERROR", "error": "Digest failed."}, True))
        line = {
            "timestamp_utc": ig.iso_utc(now),
            "anonymous_id": None,
            "program_type": None,
            "mode": mode,
            "exit_code": ig.EXIT_PASS,
            "status": "DIGEST_" + str(digest["sensor_status"]),
            "ai_drafting_allowed": None,
            "redacted_categories": [],
        }
        if not self._write_audit(line):
            return self._ok(msg_id, self._tool_result({"status": "AUDIT_LOG_UNAVAILABLE", "error": "Audit log unavailable; no result released."}, True))
        return self._ok(msg_id, self._tool_result(digest, False))

    def _call_verify(self, msg_id: Any, args: dict[str, Any]) -> dict[str, Any]:
        staff = args.get("staff_brief_text")
        if (
            set(args) - {"safe_for_claude_payload", "draft_text", "staff_brief_text"}
            or not isinstance(args.get("safe_for_claude_payload"), dict)
            or not isinstance(args.get("draft_text"), str)
            or (staff is not None and not isinstance(staff, str))
        ):
            return self._error(msg_id, INVALID_PARAMS, "Invalid tool arguments.")
        try:
            code, result = dv.verify_egress(args["safe_for_claude_payload"], args["draft_text"], staff)
        except Exception:  # fail closed; exception text could contain input
            return self._ok(msg_id, self._tool_result({"status": "INTERNAL_ERROR", "error": "Verification failed."}, True))
        now = datetime.now(timezone.utc)
        line = {
            "timestamp_utc": ig.iso_utc(now),
            "anonymous_id": dv.safe_anonymous_id(args["safe_for_claude_payload"]),
            "program_type": None,
            "mode": None,
            "exit_code": code,
            "status": result["status"],
            "ai_drafting_allowed": None,
            "redacted_categories": [c for c in result.get("pii_categories", []) if c in ig.KNOWN_CATEGORY_LABELS],
        }
        if not self._write_audit(line):
            return self._ok(msg_id, self._tool_result({"status": "AUDIT_LOG_UNAVAILABLE", "error": "Audit log unavailable; no result released."}, True))
        return self._ok(msg_id, self._tool_result(result, code == dv.EXIT_INVALID))

    # ---- dispatch -------------------------------------------------------
    def handle_line(self, raw: bytes) -> dict[str, Any] | None:
        try:
            text = raw.decode("utf-8")
            msg = json.loads(text, parse_float=Decimal, parse_constant=_reject_constant)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return self._error(None, PARSE_ERROR, "Parse error.")
        if isinstance(msg, list):
            return self._error(None, INVALID_REQUEST, "Batch requests are not supported.")
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return self._error(None, INVALID_REQUEST, "Invalid request.")
        has_id = "id" in msg
        msg_id = msg.get("id")
        if has_id and (isinstance(msg_id, bool) or not isinstance(msg_id, (str, int))):
            return self._error(None, INVALID_REQUEST, "Invalid request id.")
        method = msg.get("method")
        if not isinstance(method, str):
            if "result" in msg or "error" in msg:
                return None  # a response from the client; this server sends no requests
            return self._error(msg_id if has_id else None, INVALID_REQUEST, "Invalid request.")
        params = msg.get("params", {})
        if not isinstance(params, dict):
            return self._error(msg_id, INVALID_PARAMS, "Invalid params.") if has_id else None
        try:
            return self._dispatch(method, params, has_id, msg_id)
        except Exception:
            sys.stderr.write("internal error while handling a request\n")
            return self._error(msg_id, INTERNAL_ERROR, "Internal error.") if has_id else None

    def _dispatch(self, method: str, params: dict[str, Any], has_id: bool, msg_id: Any) -> dict[str, Any] | None:
        if method == "initialize":
            if not has_id:
                return None
            if not isinstance(params.get("protocolVersion"), str):
                return self._error(msg_id, INVALID_PARAMS, "Invalid params.")
            self.initialized = True
            return self._ok(
                msg_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "title": "Nonprofit Intake Guardrail", "version": ig.VERSION},
                    "instructions": INSTRUCTIONS,
                },
            )
        if method.startswith("notifications/"):
            return None if not has_id else self._error(msg_id, METHOD_NOT_FOUND, "Method not found.")
        if method == "ping":
            return self._ok(msg_id, {}) if has_id else None
        if method in ("tools/list", "tools/call"):
            if not has_id:
                return None
            if not self.initialized:
                return self._error(msg_id, INVALID_REQUEST, "Server not initialized.")
            if method == "tools/list":
                return self._ok(msg_id, {"tools": self.tool_definitions()})
            name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(name, str) or not isinstance(arguments, dict):
                return self._error(msg_id, INVALID_PARAMS, "Invalid params.")
            if name == "triage_intake_record":
                return self._call_triage(msg_id, arguments)
            if name == "run_queue_sensor_digest":
                return self._call_digest(msg_id, arguments)
            if name == "verify_draft_egress":
                return self._call_verify(msg_id, arguments)
            return self._error(msg_id, INVALID_PARAMS, "Unknown tool.")
        return self._error(msg_id, METHOD_NOT_FOUND, "Method not found.") if has_id else None


def write_message(stream: Any, message: dict[str, Any]) -> None:
    stream.write(json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
    stream.flush()


def serve(server: Server, stdin: Any, stdout: Any) -> None:
    while True:
        line = stdin.readline(MAX_LINE_BYTES + 1)
        if not line:
            return
        if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
            while True:  # drain the rest of the oversized line without buffering it
                chunk = stdin.readline(MAX_LINE_BYTES)
                if not chunk or chunk.endswith(b"\n"):
                    break
            write_message(stdout, Server._error(None, INVALID_REQUEST, "Request too large."))
            continue
        line = line.rstrip(b"\r\n")
        if not line.strip():
            continue
        response = server.handle_line(line)
        if response is not None:
            write_message(stdout, response)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local stdio MCP server for the nonprofit intake guardrail (no network).")
    parser.add_argument("--allowed-dir", metavar="DIR", help="Folder that run_queue_sensor_digest may read. Without it, digest calls are refused.")
    parser.add_argument("--audit-log", metavar="PATH", help="Append one sanitized JSONL line per tool call.")
    args = parser.parse_args(argv)

    allowed: Path | None = None
    if args.allowed_dir:
        try:
            allowed = Path(args.allowed_dir).resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            allowed = None
        if allowed is None or not allowed.is_dir():
            sys.stderr.write("error: --allowed-dir is not an existing directory\n")
            return 2
    server = Server(allowed, Path(args.audit_log) if args.audit_log else None)
    sys.stderr.write("nonprofit-intake-guardrail MCP server ready on stdio (digest %s)\n" % ("enabled" if allowed else "disabled"))
    try:
        serve(server, sys.stdin.buffer, sys.stdout.buffer)
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
