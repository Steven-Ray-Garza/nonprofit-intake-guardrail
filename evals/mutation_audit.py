#!/usr/bin/env python3
"""Mutation audit: prove the real test suites catch eight single-line security regressions.

Each mutant is applied to a temporary copy of the repository (never to the repository itself), the mutated copy is
compiled, and the real unit and r3 suites are run against it in subprocesses. A mutant is killed only when a suite
fails. The unmutated copy must pass first, so a kill cannot come from a broken harness.
Usage: python evals/mutation_audit.py [--evidence PATH]
Synthetic tests only: a perfect score shows these eight regressions are caught, not that every regression is."""
from __future__ import annotations

import argparse
import ast
from decimal import Decimal
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
GUARD = "core/intake_guardrail.py"
VERIFIER = "core/draft_verifier.py"
SUITES = {
    "unit_demo": ["-m", "unittest", "discover", "-s", "tests", "-p", "test_demo.py"],
    "r3": ["evals/regression_r3/test_known_defects_r3.py"],
    "unit_egress": ["-m", "unittest", "discover", "-s", "tests", "-p", "test_egress_and_csv.py"],
}
GUARD_SUITES = ["unit_demo", "r3"]
VERIFIER_SUITES = ["unit_egress"]

# (name, control, file, exact line, replacement line, suites)
MUTANTS = [
    ("M1_case_ref_echoed", "case_ref is always hashed", GUARD,
     '    return f"Client_{digest}"', '    return f"Client_{case_ref}"', GUARD_SUITES),
    ("M2_raw_notes_in_payload", "free text never enters the AI payload", GUARD,
     '        "sanitized_notes": FREE_TEXT_PLACEHOLDER,', '        "sanitized_notes": notes,', GUARD_SUITES),
    ("M3_unscreened_gate_open", "unscreened free text fails closed (exit 14)", GUARD,
     "    screen_needed = (not notes_empty) and (not screened)", "    screen_needed = False", GUARD_SUITES),
    ("M4_location_grammar_open", "unstructured state_or_county is redacted (P07)", GUARD,
     "    return LOCATION_PLACEHOLDER, False, True", "    return value, False, False", GUARD_SUITES),
    ("M5_crisis_gate_off", "listed crisis phrase escalates (exit 11)", GUARD,
     "    if crisis_hits:", "    if False and crisis_hits:", GUARD_SUITES),
    ("M6_approval_language_allowed", "commitment and approval wording is blocked in drafts", VERIFIER,
     "            hits = len(pattern.findall(cleaned))", "            hits = 0", VERIFIER_SUITES),
    ("M7_currency_mismatch_allowed", "a dollar figure must equal the verified benefit", VERIFIER,
     '            elif payload["benefit"] is None or figure != payload["benefit"]:', "            elif False:", VERIFIER_SUITES),
    ("M8_pii_echo_ignored", "personal-information patterns in a draft fail egress", VERIFIER,
     "        labels = ig.pii_labels(text)", "        labels = []", VERIFIER_SUITES),
]


def child_env() -> dict[str, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONWARNINGS="error::ResourceWarning")
    env.pop("INTAKE_ANON_SALT", None)
    return env


def run_suite(workdir: Path, suite: str, timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        proc = subprocess.run([sys.executable, *SUITES[suite]], cwd=workdir, env=child_env(), capture_output=True, text=True, timeout=timeout)
        code, tail = proc.returncode, (proc.stdout + proc.stderr)
    except subprocess.TimeoutExpired:
        code, tail = 124, "timeout"
    seconds = round(time.perf_counter() - started, 2)
    ran = ""
    for line in tail.splitlines():
        if line.startswith("Ran "):
            ran = line.strip()
    return {"suite": suite, "exit_code": code, "seconds": seconds, "ran": ran, "failed": code != 0, "output_tail": tail[-400:] if code else ""}


def copy_repo(dest: Path) -> Path:
    target = dest / "repo"
    shutil.copytree(ROOT, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
    return target


def apply_mutant(copy: Path, rel: str, old: str, new: str) -> tuple[str, str]:
    path = copy / rel
    original = path.read_text(encoding="utf-8")
    lines = original.split("\n")
    matches = [i for i, line in enumerate(lines) if line == old]
    if len(matches) != 1:
        raise SystemExit("mutation target must match exactly one line in %s, found %d" % (rel, len(matches)))
    lines[matches[0]] = new
    mutated = "\n".join(lines)
    if mutated == original:
        raise SystemExit("mutant is a no-op in %s" % rel)
    ast.parse(mutated, filename=rel)
    path.write_text(mutated, encoding="utf-8", newline="")
    return original, mutated


def merge_evidence(path: Path, key: str, data: dict[str, Any]) -> None:
    existing: dict[str, Any] = {}
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)
    existing[key] = data
    path.write_text(json.dumps(existing, indent=2, sort_keys=True, default=float) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mutation audit against temporary copies (offline).")
    parser.add_argument("--evidence", "--out", dest="evidence", metavar="PATH", help="Merge a result block into this JSON file. Must be outside the repository.")
    parser.add_argument("--timeout", type=float, default=180.0, help="Per-suite timeout in seconds.")
    args = parser.parse_args(argv)
    evidence = Path(args.evidence).resolve() if args.evidence else None
    if evidence is not None and (evidence == ROOT or ROOT in evidence.parents):
        parser.error("--evidence must be a path outside the repository tree.")

    started = time.perf_counter()
    failures: list[str] = []
    baseline: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        clean = copy_repo(Path(tmp) / "clean")
        for suite in SUITES:
            outcome = run_suite(clean, suite, args.timeout)
            baseline.append({k: outcome[k] for k in ("suite", "exit_code", "seconds", "ran")})
            if outcome["failed"]:
                failures.append("baseline suite %s failed on the unmutated copy" % suite)
        if not failures:
            for index, (name, control, rel, old, new, suites) in enumerate(MUTANTS):
                work = copy_repo(Path(tmp) / ("m%d" % index))
                original, mutated = apply_mutant(work, rel, old, new)
                began = time.perf_counter()
                killed_by, runs = "", []
                for suite in suites:
                    outcome = run_suite(work, suite, args.timeout)
                    runs.append({k: outcome[k] for k in ("suite", "exit_code", "seconds", "ran")})
                    if outcome["failed"] and outcome["exit_code"] != 124:
                        killed_by = suite
                        break
                results.append({
                    "mutant": name, "control": control, "file": rel, "changed": mutated != original, "killed": bool(killed_by),
                    "killed_by": killed_by or None, "suite_exit_code": runs[-1]["exit_code"], "suite_runs": runs,
                    "seconds": round(time.perf_counter() - began, 2),
                })
                if not killed_by:
                    failures.append("mutant %s survived" % name)
    killed = sum(1 for r in results if r["killed"])
    if not failures and killed != len(MUTANTS):
        failures.append("only %d of %d mutants were killed" % (killed, len(MUTANTS)))
    report = {
        "status": "PASS" if not failures else "FAIL",
        "mutants": len(MUTANTS),
        "killed": killed,
        "baseline": baseline,
        "results": results,
        "elapsed_seconds": round(time.perf_counter() - started, 2),
        "failures": failures,
        "boundary": "Eight targeted single-line regressions only; surviving mutants outside this list are not measured.",
    }
    if evidence is not None:
        merge_evidence(evidence, "mutation_audit", report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
