# nonprofit-intake-guardrail

[![CI](https://github.com/Steven-Ray-Garza/nonprofit-intake-guardrail/actions/workflows/ci.yml/badge.svg)](https://github.com/Steven-Ray-Garza/nonprofit-intake-guardrail/actions/workflows/ci.yml)
[![Assurance](https://github.com/Steven-Ray-Garza/nonprofit-intake-guardrail/actions/workflows/assurance.yml/badge.svg)](https://github.com/Steven-Ray-Garza/nonprofit-intake-guardrail/actions/workflows/assurance.yml)
[![Pages](https://github.com/Steven-Ray-Garza/nonprofit-intake-guardrail/actions/workflows/pages.yml/badge.svg)](https://github.com/Steven-Ray-Garza/nonprofit-intake-guardrail/actions/workflows/pages.yml)

A fail-closed gate that checks a nonprofit client intake record before any of it is shared with an AI assistant, plus a checker for the draft that comes back. It is offline, standard-library Python 3.10+, with no dependencies and no network calls. **[Try the live simulator](https://steven-ray-garza.github.io/nonprofit-intake-guardrail/)**: it runs entirely in your browser and a Content Security Policy blocks every connection.

> Synthetic demonstration only. It has not been reviewed by an independent engineer, tested with real clients or staff, or evaluated for legal compliance. Do not enter real client information.

## Table of Contents

- [What it does](#what-it-does)
- [How a record flows](#how-a-record-flows)
- [Quick start](#quick-start)
- [Exit codes](#exit-codes)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Limits](#limits)
- [Contributing and security](#contributing-and-security)

## What it does

- **Gate.** Sorts each record into one of six exit codes in a fixed precedence. Free-text notes never reach the AI payload, and `case_ref` is always hashed.
- **Egress verifier.** Runs six deterministic checks on an AI draft (promise drift, commitment language, currency, placeholders, readability, PII echo) before anyone sends it.
- **Glass-Box simulator.** A static page that shows the gate, the privacy firewall matrix and the verifier working on synthetic records.
- **Local MCP server.** Exposes the same checks as three tools over stdio for IT-approved clients.

## How a record flows

```mermaid
flowchart LR
    V[Local staff vault: raw record stays here] --> G[Fail-closed gate]
    G -->|exit 0, exit 13, or exit 10 when drafting is allowed| P[safe_for_claude_payload: structured fields only]
    G -->|exit 11, 12, 14, or exit 10 when drafting is blocked| S[Blocked: nothing is released]
    P --> AI[AI assistant drafts a message]
    AI --> EV[Egress verifier: six checks]
    EV -->|exit 0| H[A human reads it before sending]
    EV -->|exit 15| RJ[Draft rejected]
```

The gate evaluates its rules in this order and the first match wins:

```mermaid
flowchart TD
    A[Intake record] --> B{Valid schema and clock?}
    B -->|no| X12[Exit 12 INVALID_RECORD]
    B -->|yes| C{Urgent phrase in notes?}
    C -->|yes| X11[Exit 11 URGENT_HUMAN_ESCALATION]
    C -->|no| D{Privacy or sensitivity signal?}
    D -->|yes| X10[Exit 10 PRIVACY_SCRUBBED_STRUCTURED_ONLY]
    D -->|no| E{Free text without a human screen?}
    E -->|yes| X14[Exit 14 HUMAN_SAFETY_SCREEN_REQUIRED]
    E -->|no| F{MODE_COMMIT with gaps or a stale queue?}
    F -->|yes| X13[Exit 13 MISSING_INFO_HOLD]
    F -->|no| X0[Exit 0 READY_FOR_CASEWORKER]
```

## Quick start

```bash
python safety_check.py
python -m unittest discover -s tests
python core/intake_guardrail.py < samples/01_complete_food_assistance.json
```

More commands:

```bash
python evals/regression_r3/test_known_defects_r3.py
python core/intake_guardrail.py --digest samples/
python core/csv_ingest.py --digest samples/sample_foodbank_google_form_export.csv
```

Piping a record on stdin avoids leaving raw client files on disk. Options: `--mode MODE_COMMIT|MODE_EXPLORATORY` (`MODE_DRAFT` is an alias for exploratory), `--now-utc <ISO8601>`, `--audit-log <path>`. Set the environment variable `INTAKE_ANON_SALT` before use: it is prepended before hashing `case_ref` and file names, and an unsalted hash of a guessable value can be reversed by guessing.

## Exit codes

| Order | Exit | Status | Trigger |
| :--- | :--- | :--- | :--- |
| 1 | 12 | `INVALID_RECORD` | Malformed JSON, missing keys, bad types, negative or non-finite numbers, non-boolean `human_safety_screened` |
| 2 | 11 | `URGENT_HUMAN_ESCALATION` | Listed urgent phrase in notes; no free text in output |
| 3 | 10 | `PRIVACY_SCRUBBED_STRUCTURED_ONLY` | Local PII or sensitivity signal, or a non-conforming `state_or_county` (`LOCATION_UNSTRUCTURED_REDACTED`) |
| 4 | 14 | `HUMAN_SAFETY_SCREEN_REQUIRED` | Non-empty notes and `human_safety_screened` is not true |
| 5 | 13 | `MISSING_INFO_HOLD` | `MODE_COMMIT` with missing documents, assumed fields, or a queue snapshot older than 24 hours |
| 6 | 0 | `READY_FOR_CASEWORKER` | None of the above |

At exit 10, `ai_drafting_allowed` is true only when the notes are empty or `human_safety_screened` is true.

## Repository layout

```text
core/             the gate, its schema, the egress verifier, the CSV adapter, the MCP server
docs/             the zero-network Glass-Box simulator (published by GitHub Pages)
samples/          seven synthetic samples (06 is a Markdown case study) and a 15-row synthetic CSV export
tests/            unit, adversarial, protocol and docs-audit tests
evals/            r3 regression suite, Python-to-JavaScript parity, surge replay, mutation audit
mcp/              IT security manifest and a client config example
skills/           an agentskills.io skill for the drafting step (it does not bundle the script)
playbooks/        staff playbook, supervisor answer key, Claude Project instructions
reference/        detailed documentation (see below)
safety_check.py   repository-wide static audit, standard library only
.github/          CI, assurance and Pages workflows, issue and pull request templates
```

## Documentation

| Topic | Where |
| :--- | :--- |
| What is enforced, what is not, and what is not established | [reference/threat-model.md](reference/threat-model.md) |
| Egress verifier checks and the CSV adapter | [reference/egress-verifier-and-csv.md](reference/egress-verifier-and-csv.md) |
| Local MCP server and its approval boundaries | [reference/mcp-server.md](reference/mcp-server.md) |
| Simulator walkthrough, assurance CI and claim boundaries | [reference/simulator-and-ci.md](reference/simulator-and-ci.md) |
| External sources | [reference/sources.md](reference/sources.md) |
| Release notes | [CHANGELOG.md](CHANGELOG.md) |

## Limits

- Pattern detection is a secondary signal, not de-identification.
- `human_safety_screened` and `field_provenance` are declarations that nothing can verify.
- Staff can bypass the tool and paste raw notes into an AI assistant. No code can stop that.
- Real-client safety, HIPAA or other legal compliance, usability with staff, and effectiveness are not established. Passing tests are not evidence of any of them.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and [SECURITY.md](SECURITY.md) to report a vulnerability. Licensed under Apache-2.0 (see [LICENSE](LICENSE)). The license text has no copyright holder line yet; the repository owner should set one.
