#!/usr/bin/env python3
"""In-memory CSV adapter: Google Forms / Salesforce Nonprofit exports -> v1.2.1 intake records.

Every row is converted to an intake dict in memory and evaluated by core/intake_guardrail.py. Nothing is
written to disk by this module (no temporary JSON files, no copies of the CSV). The only write it can cause is
the optional --audit-log line, which is made by the guardrail's own audit writer. The CSV export itself is a
sensitive file that stays wherever the organization keeps it.

Modes:
  --digest CSV         PII-free QUEUE_SENSOR_DIGEST over every row, with ROW_<10 hex> labels.
  --row N CSV          Evaluate the Nth data row (1-based, header excluded) and print the standard guardrail JSON
                       with its exit code (0, 10, 11, 12, 13, 14).

Limits and claims:
  - Column matching uses a small alias table (see FIELD_ALIASES). Unmatched columns with a value are passed to the
    guardrail as unknown fields, so PII in them is detected and counted but never echoed. Only the form
    "Timestamp" column is dropped.
  - Values are normalized conservatively; anything unrecognized is passed through raw so the guardrail rejects it
    (exit 12) instead of this adapter guessing.
  - Row labels hash the row position, not the client. They are stable only while the export keeps its row order.
  - Synthetic tests only. Not validated against real Google Forms or Salesforce exports.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import intake_guardrail as ig  # noqa: E402

EXIT_RUNTIME = 1
EXIT_INVALID = ig.EXIT_SCHEMA_ERROR
MAX_BYTES = 5 * 1024 * 1024
MAX_ROWS = 10000
MAX_EXTRA_CHARS = 2000
MODES = ("MODE_COMMIT", "MODE_EXPLORATORY", "MODE_DRAFT")

FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "case_ref": ("case reference", "case ref", "case id", "record id"),
    "program_type": ("program type", "program", "service requested"),
    "client_name": ("client name", "name", "full name"),
    "household_size": ("household size", "number in household"),
    "state_or_county": ("state or county", "county", "location", "state"),
    "documents_provided": ("documents provided", "documents"),
    "intake_notes": ("intake notes", "notes", "additional notes"),
    "human_safety_screened": ("human safety screened", "safety screened", "screened by staff"),
    "sensitivity": ("sensitivity",),
    "estimated_monthly_benefit_usd": ("estimated monthly benefit usd", "estimated monthly benefit", "estimated benefit"),
    "unverified_fields": ("unverified fields", "assumed fields"),
    "current_backlog_days": ("queue backlog days", "current backlog days", "backlog days"),
    "as_of_utc": ("queue as of utc", "queue as of", "as of utc"),
}
IGNORED_HEADERS = {"timestamp"}
_ALIAS_LOOKUP = {alias: field for field, aliases in FIELD_ALIASES.items() for alias in aliases}
_TRUE = {"yes", "y", "true", "1"}
_FALSE = {"no", "n", "false", "0", ""}


class CsvError(ValueError):
    """Fixed-text CSV problem. Messages never include cell values."""


def _key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def _snake(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def row_label(index: int) -> str:
    salt = os.environ.get("INTAKE_ANON_SALT", "")
    return "ROW_" + hashlib.sha256((salt + "ROW:" + str(index)).encode("utf-8")).hexdigest()[:10].upper()


def build_header_map(fieldnames: list[str] | None) -> dict[str, str]:
    """Map each CSV header to an intake field name, '' for an unknown column, or None-like ignore marker."""
    if not fieldnames:
        raise CsvError("The CSV has no header row.")
    mapping: dict[str, str] = {}
    seen: set[str] = set()
    for header in fieldnames:
        norm = _key(header or "")
        if norm in IGNORED_HEADERS:
            mapping[header] = "@ignore"
            continue
        field = _ALIAS_LOOKUP.get(norm)
        if field is None:
            mapping[header] = ""
            continue
        if field in seen:
            raise CsvError("Two columns map to the same intake field.")
        seen.add(field)
        mapping[header] = field
    if "case_ref" not in seen or "program_type" not in seen:
        raise CsvError("The CSV must have case reference and program type columns.")
    return mapping


def _split(value: str) -> list[str]:
    parts = value.split(";") if ";" in value else value.split(",")
    return [p.strip() for p in parts if p.strip()]


def row_to_record(row: dict[str, str], header_map: dict[str, str]) -> dict[str, Any]:
    if None in row:
        raise CsvError("A row has more cells than the header.")
    record: dict[str, Any] = {"intake_notes": ""}
    queue: dict[str, str] = {}
    for header, raw in row.items():
        field = header_map.get(header, "")
        value = (raw or "").strip()
        if field == "@ignore":
            continue
        if field == "":
            name = _snake(header or "")
            if value and name:
                record["csv_extra_" + name] = value[:MAX_EXTRA_CHARS]
            continue
        if field == "case_ref":
            record["case_ref"] = value
        elif field == "program_type":
            record["program_type"] = _snake(value)
        elif field == "client_name" and value:
            record["client_name"] = value
        elif field == "household_size" and value:
            record["household_size"] = int(value) if re.fullmatch(r"\d{1,3}", value) else value
        elif field == "state_or_county" and value:
            record["state_or_county"] = value
        elif field == "documents_provided":
            record["documents_provided"] = [_snake(item) for item in _split(value) if _snake(item)]
        elif field == "intake_notes":
            record["intake_notes"] = value
        elif field == "human_safety_screened":
            lowered = value.lower()
            record["human_safety_screened"] = True if lowered in _TRUE else (False if lowered in _FALSE else value)
        elif field == "sensitivity" and value:
            record["sensitivity"] = value.upper()
        elif field == "estimated_monthly_benefit_usd" and value:
            record["estimated_monthly_benefit_usd"] = value.replace("$", "").replace(",", "").strip()
        elif field == "unverified_fields" and value:
            record["field_provenance"] = {_snake(item): "ASSUMED" for item in _split(value) if _snake(item)}
        elif field in ("current_backlog_days", "as_of_utc") and value:
            queue["as_of_utc" if field == "as_of_utc" else "current_backlog_days"] = value
    if queue:
        record["queue_metrics"] = queue
    return record


def read_rows(path: Path) -> tuple[dict[str, str], list[dict[str, str]]]:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise CsvError("The CSV file is too large.")
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle, restval="")
            header_map = build_header_map(reader.fieldnames)
            rows: list[dict[str, str]] = []
            for row in reader:
                rows.append(row)
                if len(rows) > MAX_ROWS:
                    raise CsvError("The CSV has too many rows.")
    except UnicodeDecodeError as exc:
        raise CsvError("The CSV is not valid UTF-8.") from exc
    except csv.Error as exc:
        raise CsvError("The CSV could not be parsed.") from exc
    return header_map, rows


def evaluate_row(row: dict[str, str], header_map: dict[str, str], mode: str, now: datetime) -> tuple[int, dict[str, Any]]:
    try:
        record = row_to_record(row, header_map)
    except CsvError as exc:
        return EXIT_INVALID, {"status": "INVALID_RECORD", "exit_code": EXIT_INVALID, "error": str(exc)}
    try:
        return ig.evaluate_intake(record, mode, now)
    except Exception:  # fail closed: never a pass after an unexpected error
        return EXIT_INVALID, {"status": "INVALID_RECORD", "exit_code": EXIT_INVALID, "error": "Internal evaluation error"}


def build_digest(items: list[tuple[int, int, dict[str, Any]]], mode: str) -> dict[str, Any]:
    counts = {
        "total_rows_scanned": len(items), "ready_for_caseworker": 0, "missing_info_holds": 0, "privacy_scrubbed_cases": 0,
        "human_safety_screen_required": 0, "urgent_crisis_escalations": 0, "broken_or_unreadable_rows": 0,
        "overloaded_queue_cases": 0, "stale_queue_snapshots": 0, "duplicate_cases_skipped": 0,
    }
    missing_counter: Counter[str] = Counter()
    urgent: list[dict[str, Any]] = []
    broken: list[dict[str, str]] = []
    rows_out: list[dict[str, Any]] = []
    waits: list[Decimal] = []
    seen: set[str] = set()
    for index, code, result in items:
        label = row_label(index)
        if code == ig.EXIT_SCHEMA_ERROR:
            counts["broken_or_unreadable_rows"] += 1
            broken.append({"row": label, "reason": str(result.get("error", "Schema validation error"))})
            continue
        if code == ig.EXIT_CRISIS_ESCALATION:
            counts["urgent_crisis_escalations"] += 1
            urgent.append({"row": label, "anonymous_id": result["anonymous_id"], "crisis_signals": result["crisis_signals"], "action": "IMMEDIATE_LIVE_HUMAN_SUPERVISOR_ESCALATION"})
            rows_out.append({"row": label, "anonymous_id": result["anonymous_id"], "program_type": result["program_type"], "zone": "RED", "status": result["status"], "exit_code": code, "honest_estimated_days": None, "missing_document_count": None})
            continue
        payload = result["safe_for_claude_payload"]
        anon = payload["anonymous_id"]
        if anon in seen:
            counts["duplicate_cases_skipped"] += 1
            continue
        seen.add(anon)
        missing = payload["missing_documents"]
        for doc in missing:
            missing_counter[doc] += 1
        window = payload["callback_window"]
        waits.append(Decimal(window["honest_estimated_days"]))
        overloaded = bool(window["queue_overload_override"])
        counts["overloaded_queue_cases"] += int(overloaded)
        counts["stale_queue_snapshots"] += int(bool(window["queue_metrics_stale"]))
        if code == ig.EXIT_PASS:
            counts["ready_for_caseworker"] += 1
            zone = "GREEN"
        elif code == ig.EXIT_PRIVACY_SCRUBBED:
            counts["privacy_scrubbed_cases"] += 1
            counts["missing_info_holds"] += int(bool(result.get("caseworker_queue_protected")))
            counts["human_safety_screen_required"] += int(bool(result.get("human_safety_screen_required")))
            zone = "YELLOW"
        elif code == ig.EXIT_HUMAN_SCREEN_REQUIRED:
            counts["human_safety_screen_required"] += 1
            zone = "YELLOW"
        elif code == ig.EXIT_MISSING_INFO:
            counts["missing_info_holds"] += 1
            zone = "YELLOW"
        else:
            zone = "RED"
        if overloaded:
            zone = "RED"
        elif window["queue_metrics_stale"] and zone == "GREEN":
            zone = "YELLOW"
        rows_out.append({"row": label, "anonymous_id": anon, "program_type": payload["program_type"], "zone": zone, "status": result["status"], "exit_code": code, "honest_estimated_days": window["honest_estimated_days"], "queue_overload_override": overloaded, "queue_metrics_stale": window["queue_metrics_stale"], "missing_document_count": len(missing)})
    recurring = [{"document": d, "missing_count": n, "upstream_form_fix_recommended": n >= 2} for d, n in sorted(missing_counter.items(), key=lambda kv: (-kv[1], kv[0]))]
    if counts["urgent_crisis_escalations"] or counts["broken_or_unreadable_rows"] or counts["overloaded_queue_cases"]:
        status = "RED"
    elif counts["missing_info_holds"] or counts["privacy_scrubbed_cases"] or counts["human_safety_screen_required"] or counts["stale_queue_snapshots"]:
        status = "YELLOW"
    else:
        status = "GREEN"
    if counts["urgent_crisis_escalations"]:
        bottleneck = "IMMEDIATE_CRISIS_HANDOFF_REQUIRED"
    elif counts["broken_or_unreadable_rows"]:
        bottleneck = "BROKEN_DATA_CONNECTOR_OR_BAD_EXPORTS"
    elif counts["overloaded_queue_cases"]:
        bottleneck = "DOWNSTREAM_CASEWORKER_QUEUE_OVERLOAD"
    elif counts["human_safety_screen_required"]:
        bottleneck = "UNSCREENED_FREE_TEXT_AWAITING_HUMAN_SAFETY_SCREEN"
    elif counts["stale_queue_snapshots"]:
        bottleneck = "STALE_QUEUE_METRICS"
    elif recurring and recurring[0]["missing_count"] >= 2:
        bottleneck = "RECURRING_MISSING_DOC: " + recurring[0]["document"]
    else:
        bottleneck = "FLOW_HEALTHY_NO_ACTIVE_BOTTLENECK"
    return {
        "report_type": "QUEUE_SENSOR_DIGEST",
        "row_labels": "ROW_<SHA-256 prefix of the row position>; client data and row numbers are never emitted",
        "mode": ig.normalize_mode(mode),
        "sensor_status": status,
        "primary_bottleneck_signal": bottleneck,
        "summary_counts": counts,
        "queue_health": {
            "max_honest_estimated_days": ig.q1(max(waits)) if waits else "0.0",
            "avg_honest_estimated_days": ig.q1(sum(waits, Decimal("0")) / Decimal(len(waits))) if waits else "0.0",
            "downstream_capacity_warning": counts["overloaded_queue_cases"] > 0,
        },
        "urgent_crisis_alerts": urgent,
        "broken_or_unreadable_records": broken,
        "top_recurring_missing_documents": recurring,
        "cases": rows_out,
    }


def _utc_arg(text: str) -> datetime:
    try:
        return ig.parse_utc(text, "--now-utc")
    except ig.SchemaError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="In-memory CSV adapter for the intake guardrail (no network, no temp files).")
    parser.add_argument("csv_path", nargs="?", help="CSV export (used with --row).")
    parser.add_argument("--digest", metavar="CSV", help="Evaluate every row and print a PII-free queue sensor digest.")
    parser.add_argument("--row", type=int, metavar="N", help="Evaluate the Nth data row (1-based).")
    parser.add_argument("--mode", choices=MODES, default="MODE_COMMIT")
    parser.add_argument("--now-utc", type=_utc_arg, default=None, metavar="ISO8601")
    parser.add_argument("--audit-log", metavar="PATH", help="Append one sanitized JSONL line per invocation.")
    args = parser.parse_args(argv)
    if bool(args.digest) == (args.row is not None):
        parser.error("Choose exactly one of --digest CSV or --row N CSV.")
    if args.digest and args.csv_path:
        parser.error("Give the CSV path to --digest, not as a positional argument.")
    if args.row is not None and not args.csv_path:
        parser.error("--row requires the CSV path.")
    now = args.now_utc or datetime.now(timezone.utc)
    audit = Path(args.audit_log) if args.audit_log else None

    def finish(code: int, result: dict[str, Any], line: dict[str, Any] | None = None) -> int:
        if audit is not None:
            try:
                ig.append_audit_line(audit, line or ig.audit_line_for(code, result, args.mode, now))
            except OSError:
                print("Error: audit log could not be written; no result released.", file=sys.stderr)
                return EXIT_RUNTIME
        print(json.dumps(result, indent=2))
        return code

    path = Path(args.digest or args.csv_path)
    try:
        header_map, rows = read_rows(path)
    except CsvError as exc:
        return finish(EXIT_INVALID, {"status": "INVALID_RECORD", "exit_code": EXIT_INVALID, "error": str(exc)})
    except OSError:
        print("Error reading the CSV.", file=sys.stderr)
        return EXIT_RUNTIME

    if args.digest:
        items = []
        for index, row in enumerate(rows, start=1):
            code, result = evaluate_row(row, header_map, args.mode, now)
            items.append((index, code, result))
        digest = build_digest(items, args.mode)
        line = {"timestamp_utc": ig.iso_utc(now), "anonymous_id": None, "program_type": None, "mode": ig.normalize_mode(args.mode),
                "exit_code": ig.EXIT_PASS, "status": "DIGEST_" + digest["sensor_status"], "ai_drafting_allowed": None, "redacted_categories": []}
        return finish(ig.EXIT_PASS, digest, line)

    if args.row < 1 or args.row > len(rows):
        print("Error: row number is out of range.", file=sys.stderr)
        return EXIT_RUNTIME
    code, result = evaluate_row(rows[args.row - 1], header_map, args.mode, now)
    return finish(code, result)


if __name__ == "__main__":
    raise SystemExit(main())
