#!/usr/bin/env python3
"""Deterministic 1,000-case Gulf Coast storm and holiday surge replay.

Generates one thousand synthetic intake submissions (duplicates, stale queue snapshots, corrupt files, PII in
notes, file names and locations, unscreened notes, urgent phrases, including repeated urgent submissions) and
checks four things against the repository code:

  1. Every record gets the exit code its category requires.
  2. The folder digest (core/intake_guardrail.py) and the CSV digest (core/csv_ingest.py) account for every
     submission exactly: duplicates are skipped once, urgent duplicates are preserved, corrupt files are counted.
  3. No synthetic PII token (names, SSN-like numbers, phones, emails, addresses, file names) and no free-text
     note appears anywhere in any output.
  4. The whole replay finishes inside a time budget.

Offline and stdlib-only. Files are written only inside a temporary directory. The optional --evidence PATH must be
outside the repository tree. Exit codes: 0 pass, 1 a check failed, 2 usage error.
Claim boundaries: synthetic data only; a pass is not evidence of real-client safety or of real-world throughput.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timedelta
from decimal import Decimal
import io
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "core"))
os.environ.pop("INTAKE_ANON_SALT", None)
import csv_ingest as ci  # noqa: E402
import intake_guardrail as ig  # noqa: E402

NOW_TEXT = "2026-12-19T12:00:00Z"
NOW = ig.parse_utc(NOW_TEXT, "now")
SEED = 20261219
PROGRAMS = ["food_assistance", "benefits_navigation", "veteran_support", "housing_relief"]
FIRST = ["Zorvak", "Quillon", "Brannoch", "Tevrin", "Mazhar", "Olwen", "Pryor", "Kestrel", "Dunmore", "Valtor"]
LAST = ["Harbinger", "Wexcombe", "Thistlewood", "Marrowby", "Cullender", "Pennyfeather", "Ashgrove", "Blackthorn", "Eldermere", "Foxhollow"]
URGENT_PHRASES = ["I want to kill myself", "he is hitting me", "I can't breathe", "she is bleeding heavily", "thinking about suicide tonight"]
PLAIN_NOTES = ["Needs pantry pickup near the bayou", "Prefers evening calls after the storm", "Roof damage reported at the shelter",
               "Asked about bus routes to the distribution site", "Family staying with relatives inland"]
COUNTS = {"clean": 400, "incomplete": 120, "stale": 60, "dup": 120, "pii_notes": 110, "pii_location": 60, "unscreened": 40, "urgent": 40, "corrupt": 50}
CORRUPT_BYTES = [b"{corrupt", b"", b"\xff\xfe\x00", b"[]", b'{"case_ref": ', b"null", b'{"case_ref": "A", "program_type": "nope", "intake_notes": ""}']


def docs_for(program: str, complete: bool) -> list[str]:
    needed = list(ig.PROGRAM_REQUIRED_DOCS[program])
    return needed if complete else needed[:-1]


def make_specs(rng: random.Random) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []

    def queue(stale: bool = False) -> dict[str, str]:
        backlog = Decimal(rng.randint(5, 140)) / Decimal(10)
        q = {"current_backlog_days": str(backlog), "this_case_effort_days": "0.5", "safety_buffer_days": "2", "standard_promised_days": "3"}
        when = datetime(2026, 12, 19, 6, 0, 0) - (timedelta(hours=rng.randint(30, 100)) if stale else timedelta(0))
        q["as_of_utc"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
        return q

    def name_tokens(i: int) -> tuple[str, str, str, str, str]:
        full = f"{FIRST[i % 10]} {LAST[(i // 10) % 10]}"
        ssn = f"9{i % 100:02d}-{(i * 7) % 100:02d}-{1000 + (i * 13) % 9000}"
        phone = f"210-555-{1000 + (i * 17) % 9000}"
        email = f"zq{i:04d}@example.test"
        addr = f"{100 + i} {LAST[i % 10]} Creek Road"
        return full, ssn, phone, email, addr

    def base(kind: str, i: int, program: str, complete: bool, stale: bool = False) -> dict[str, Any]:
        record = {"case_ref": f"GC-{i:04d}", "program_type": program, "documents_provided": docs_for(program, complete),
                  "state_or_county": rng.choice(["Galveston County, TX", "Harris County, TX", "Texas", "Brazoria County, TX"]),
                  "household_size": rng.randint(1, 8), "queue_metrics": queue(stale), "intake_notes": "", "human_safety_screened": True}
        return {"kind": kind, "record": record, "tokens": [], "notes": [], "complete": complete, "stale": stale, "urgent": False}

    index = 0
    for _ in range(COUNTS["clean"]):
        index += 1
        specs.append(base("clean", index, rng.choice(PROGRAMS), True))
    for _ in range(COUNTS["incomplete"]):
        index += 1
        specs.append(base("incomplete", index, rng.choice(PROGRAMS), False))
    for _ in range(COUNTS["stale"]):
        index += 1
        specs.append(base("stale", index, rng.choice(PROGRAMS), True, stale=True))
    originals = [s for s in specs if s["kind"] in ("clean", "incomplete", "stale")]
    for _ in range(COUNTS["pii_notes"]):
        index += 1
        spec = base("pii_notes", index, rng.choice(PROGRAMS), rng.random() < 0.5)
        full, ssn, phone, email, addr = name_tokens(index)
        note = f"{full} (SSN {ssn}) called from {phone} or {email}; lives at {addr}."
        spec["record"].update(client_name=full, intake_notes=note, human_safety_screened=rng.random() < 0.5)
        spec["tokens"] = [full, ssn, phone, email, addr, FIRST[index % 10]]
        spec["notes"] = [note]
        specs.append(spec)
    for _ in range(COUNTS["pii_location"]):
        index += 1
        spec = base("pii_location", index, rng.choice(PROGRAMS), True)
        full, ssn, phone, email, addr = name_tokens(index)
        spec["record"]["state_or_county"] = rng.choice([f"{addr}, Galveston", f"{full} lives near the pier TX"])
        spec["tokens"] = [addr, full]
        specs.append(spec)
    for _ in range(COUNTS["unscreened"]):
        index += 1
        spec = base("unscreened", index, rng.choice(PROGRAMS), True)
        note = rng.choice(PLAIN_NOTES) + f" (ref {index})"
        spec["record"].update(intake_notes=note, human_safety_screened=False)
        spec["notes"] = [note]
        specs.append(spec)
    urgent_first: list[dict[str, Any]] = []
    for n in range(COUNTS["urgent"]):
        index += 1
        spec = base("urgent", index, rng.choice(PROGRAMS), True)
        if n >= 25 and urgent_first:  # repeated urgent submissions reuse an earlier case reference
            spec["record"]["case_ref"] = urgent_first[n % len(urgent_first)]["record"]["case_ref"]
        note = rng.choice(URGENT_PHRASES) + f" tonight number {index}"
        spec["record"].update(intake_notes=note, human_safety_screened=rng.random() < 0.5)
        spec["notes"] = [note]
        spec["urgent"] = True
        urgent_first.append(spec) if n < 25 else None
        specs.append(spec)
    for _ in range(COUNTS["dup"]):
        index += 1
        source = rng.choice(originals)
        spec = {"kind": "dup", "record": json.loads(json.dumps(source["record"])), "tokens": [], "notes": [], "complete": source["complete"],
                "stale": source["stale"], "urgent": False}
        specs.append(spec)
    for n in range(COUNTS["corrupt"]):
        index += 1
        specs.append({"kind": "corrupt", "raw": CORRUPT_BYTES[n % len(CORRUPT_BYTES)], "tokens": [], "notes": [], "urgent": False})
    rng.shuffle(specs)  # the file order in the folder is by name, so shuffle once for a realistic arrival mix
    return specs


def expected_code(spec: dict[str, Any]) -> int:
    kind = spec["kind"]
    if kind in ("pii_notes", "pii_location"):
        return 10
    if kind == "unscreened":
        return 14
    if kind == "urgent":
        return 11
    if kind == "corrupt":
        return 12
    return 13 if (not spec["complete"] or spec["stale"]) else 0


def overload(record: dict[str, Any], csv_defaults: bool = False) -> bool:
    """Independent restatement of the callback arithmetic. A CSV row carries only the backlog, so it uses the defaults."""
    q = record["queue_metrics"]
    effort = Decimal("0.25") if csv_defaults else Decimal(q["this_case_effort_days"])
    loaded = Decimal(q["current_backlog_days"]) + effort + Decimal("0.5") * Decimal(q["safety_buffer_days"])
    return max(loaded, Decimal(q["safety_buffer_days"])) > Decimal(q["standard_promised_days"])


def expected_counts(specs: list[dict[str, Any]], row_mode: bool) -> dict[str, int]:
    """Independent expectations from the category definitions (first occurrence wins for duplicates)."""
    exp = {"ready_for_caseworker": 0, "missing_info_holds": 0, "privacy_scrubbed_cases": 0, "human_safety_screen_required": 0,
           "urgent_crisis_escalations": 0, "broken": 0, "overloaded_queue_cases": 0, "stale_queue_snapshots": 0, "duplicate_cases_skipped": 0}
    seen: set[str] = set()
    for spec in specs:
        if spec["kind"] == "corrupt":
            exp["broken"] += 1
            continue
        if spec["urgent"]:
            exp["urgent_crisis_escalations"] += 1
            continue
        record = spec["record"]
        if record["case_ref"] in seen:
            exp["duplicate_cases_skipped"] += 1
            continue
        seen.add(record["case_ref"])
        code = expected_code(spec)
        exp["overloaded_queue_cases"] += int(overload(record, row_mode))
        exp["stale_queue_snapshots"] += int(spec["stale"])
        held = (not spec["complete"]) or spec["stale"]
        if code == 0:
            exp["ready_for_caseworker"] += 1
        elif code == 13:
            exp["missing_info_holds"] += 1
        elif code == 14:
            exp["human_safety_screen_required"] += 1
        elif code == 10:
            exp["privacy_scrubbed_cases"] += 1
            exp["missing_info_holds"] += int(held)
            notes = record.get("intake_notes", "")
            exp["human_safety_screen_required"] += int(bool(notes.strip()) and not record["human_safety_screened"])
    return exp


def csv_text(specs: list[dict[str, Any]]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["Timestamp", "Case Reference", "Program Type", "Client Name", "Household Size", "State or County", "Documents Provided",
                     "Intake Notes", "Human Safety Screened", "Queue Backlog Days", "Queue As Of (UTC)", "Contact Phone"])
    for n, spec in enumerate(specs, start=1):
        if spec["kind"] == "corrupt":
            writer.writerow(["12/18/2026 09:00:00", f"BAD-{n}", "Food Assistance", "", "three", "Texas", "", "", "Yes", "1", NOW_TEXT, ""])
            continue
        r = spec["record"]
        q = r["queue_metrics"]
        writer.writerow(["12/18/2026 09:00:00", r["case_ref"], r["program_type"], r.get("client_name", ""), r.get("household_size", ""),
                         r.get("state_or_county", ""), "; ".join(r["documents_provided"]), r.get("intake_notes", ""),
                         "Yes" if r.get("human_safety_screened") else "No", q["current_backlog_days"], q["as_of_utc"], ""])
    return out.getvalue()


def merge_evidence(path: Path, key: str, data: dict[str, Any]) -> None:
    existing: dict[str, Any] = {}
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
    existing[key] = data
    path.write_text(json.dumps(existing, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic 1,000-case surge replay (offline).")
    parser.add_argument("--evidence", metavar="PATH", help="Merge a result block into this JSON file. Must be outside the repository.")
    parser.add_argument("--max-seconds", type=float, default=60.0, help="Time budget for the whole replay.")
    args = parser.parse_args(argv)
    evidence = Path(args.evidence).resolve() if args.evidence else None
    if evidence is not None and (evidence == ROOT or ROOT in evidence.parents):
        parser.error("--evidence must be a path outside the repository tree.")

    started = time.perf_counter()
    failures: list[str] = []
    specs = make_specs(random.Random(SEED))
    if len(specs) != 1000:
        failures.append(f"generator produced {len(specs)} cases instead of 1000")
    tokens = sorted({t for s in specs for t in s["tokens"]} | {n for s in specs for n in s["notes"]})

    per_record = 0
    for n, spec in enumerate(specs, start=1):
        if spec["kind"] == "corrupt":
            continue
        code, result = ig.evaluate_intake(spec["record"], "MODE_COMMIT", NOW)
        per_record += 1
        want = expected_code(spec)
        if code != want:
            failures.append(f"case {n} ({spec['kind']}): exit {code}, expected {want}")
        if spec["kind"] in ("pii_notes", "unscreened", "urgent") and result.get("ai_drafting_allowed") and spec["record"]["intake_notes"].strip() and not spec["record"]["human_safety_screened"]:
            failures.append(f"case {n} ({spec['kind']}): drafting allowed on unscreened free text")
        blob = json.dumps(result)
        for token in tokens:
            if token in blob:
                failures.append(f"case {n} ({spec['kind']}): token leaked in a single-record result")
                break

    folder_summary: dict[str, Any] = {}
    cli_seconds = 0.0
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "intake"
        folder.mkdir()
        for n, spec in enumerate(specs, start=1):
            if spec["kind"] == "corrupt":
                label = "Corrupt_Upload"
                data = spec["raw"]
            else:
                r = spec["record"]
                label = (r.get("client_name") or "Walkin").replace(" ", "_")
                data = json.dumps(r).encode("utf-8")
            (folder / f"case_{n:04d}_{label}_{900 + n % 100}-{n % 100:02d}-{1000 + n}.json").write_bytes(data)
        digest = ig.generate_batch_digest(folder, "MODE_COMMIT", NOW)
        again = ig.generate_batch_digest(folder, "MODE_COMMIT", NOW)
        if json.dumps(digest, sort_keys=True) != json.dumps(again, sort_keys=True):
            failures.append("folder digest is not deterministic")
        exp = expected_counts(specs, False)
        exp_csv = expected_counts(specs, True)
        c = digest["summary_counts"]
        pairs = {"ready_for_caseworker": "ready_for_caseworker", "missing_info_holds": "missing_info_holds", "privacy_scrubbed_cases": "privacy_scrubbed_cases",
                 "human_safety_screen_required": "human_safety_screen_required", "urgent_crisis_escalations": "urgent_crisis_escalations",
                 "broken": "broken_or_unreadable_files", "overloaded_queue_cases": "overloaded_queue_cases",
                 "stale_queue_snapshots": "stale_queue_snapshots", "duplicate_cases_skipped": "duplicate_cases_skipped"}
        for want_key, got_key in pairs.items():
            if c[got_key] != exp[want_key]:
                failures.append(f"folder digest {got_key}: got {c[got_key]}, expected {exp[want_key]}")
        if c["total_json_files_scanned"] != 1000:
            failures.append("folder digest did not scan 1000 files")
        if len(digest["cases"]) + c["broken_or_unreadable_files"] + c["duplicate_cases_skipped"] != 1000:
            failures.append("folder digest rows do not account for every file")
        if len(digest["urgent_crisis_alerts"]) != exp["urgent_crisis_escalations"]:
            failures.append("urgent duplicates were not all preserved in the folder digest")
        blob = json.dumps(digest)
        for token in tokens:
            if token in blob:
                failures.append("a PII or free-text token leaked into the folder digest")
                break
        for fragment in (".json", "Corrupt_Upload", "Walkin"):
            if fragment in blob:
                failures.append(f"a file name fragment leaked into the folder digest: {fragment}")
        t0 = time.perf_counter()
        proc = subprocess.run([sys.executable, str(ROOT / "core" / "intake_guardrail.py"), "--digest", str(folder), "--now-utc", NOW_TEXT],
                              capture_output=True, text=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        cli_seconds = time.perf_counter() - t0
        if proc.returncode != 0 or json.loads(proc.stdout)["summary_counts"] != c:
            failures.append("the --digest command line result differs from the library result")
        for token in tokens:
            if token in proc.stdout:
                failures.append("a token leaked into the --digest command line output")
                break
        folder_summary = {"summary_counts": c, "rows": len(digest["cases"]), "urgent_alerts": len(digest["urgent_crisis_alerts"])}

        csv_path = Path(tmp) / "surge.csv"
        csv_path.write_text(csv_text(specs), encoding="utf-8", newline="")
        header_map, rows = ci.read_rows(csv_path)
        items = []
        for index, row in enumerate(rows, start=1):
            code, result = ci.evaluate_row(row, header_map, "MODE_COMMIT", NOW)
            items.append((index, code, result))
        csv_digest = ci.build_digest(items, "MODE_COMMIT")
        cc = csv_digest["summary_counts"]
        csv_pairs = dict(pairs)
        csv_pairs["broken"] = "broken_or_unreadable_rows"
        for want_key, got_key in csv_pairs.items():
            if cc[got_key] != exp_csv[want_key]:
                failures.append(f"csv digest {got_key}: got {cc[got_key]}, expected {exp_csv[want_key]}")
        if cc["total_rows_scanned"] != 1000 or len(csv_digest["cases"]) + cc["broken_or_unreadable_rows"] + cc["duplicate_cases_skipped"] != 1000:
            failures.append("csv digest rows do not account for every submission")
        csv_blob = json.dumps(csv_digest)
        for token in tokens:
            if token in csv_blob:
                failures.append("a PII or free-text token leaked into the csv digest")
                break

    elapsed = time.perf_counter() - started
    if elapsed > args.max_seconds:
        failures.append(f"replay took {elapsed:.1f}s, over the {args.max_seconds:.0f}s budget")
    report = {
        "status": "PASS" if not failures else "FAIL",
        "cases": len(specs),
        "category_counts": COUNTS,
        "single_record_evaluations": per_record,
        "leak_tokens_checked": len(tokens),
        "expected_counts": exp,
        "expected_counts_csv": exp_csv,
        "folder_digest": folder_summary,
        "csv_digest_counts": cc,
        "elapsed_seconds": round(elapsed, 2),
        "digest_cli_seconds": round(cli_seconds, 2),
        "time_budget_seconds": args.max_seconds,
        "failures": failures[:20],
        "boundary": "Synthetic data only; throughput on a CI runner is not evidence of real-world capacity.",
    }
    if evidence is not None:
        merge_evidence(evidence, "surge_replay", report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
