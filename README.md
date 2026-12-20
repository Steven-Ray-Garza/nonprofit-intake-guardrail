# nonprofit-intake-guardrail

## Table of Contents

- [1. Status](#1-status)
- [2. Quick start](#2-quick-start)
- [3. Exit code precedence](#3-exit-code-precedence)
- [4. What changed in v1.2.1](#4-what-changed-in-v121)
- [5. Threat model and claim boundaries](#5-threat-model-and-claim-boundaries)
- [6. Repository layout](#6-repository-layout)
- [7. Sources for external statements](#7-sources-for-external-statements)
- [8. Local MCP server (stdio)](#8-local-mcp-server-stdio)

## 1. Status

A bounded, offline Python 3.10+ prototype that runs before a nonprofit intake record is shared with an AI assistant. It uses the standard library only. It has been tested with synthetic records only. It has not been reviewed by an independent engineer, tested with real clients or staff, or evaluated for legal compliance. It is a demonstration, not a production system.

## 2. Quick start

```bash
python safety_check.py
python -m unittest discover -s tests -v
python evals/regression_r3/test_known_defects_r3.py
python core/intake_guardrail.py < samples/01_complete_food_assistance.json
python core/intake_guardrail.py --digest samples/
```

Piping a record on stdin avoids leaving raw client files on disk. Options: `--mode MODE_COMMIT|MODE_EXPLORATORY` (`MODE_DRAFT` is an alias for exploratory), `--now-utc <ISO8601>`, `--audit-log <path>`. Set the environment variable `INTAKE_ANON_SALT` before use: it is prepended before hashing `case_ref` and file names, and an unsalted hash of a guessable value can be reversed by guessing.

## 3. Exit code precedence

The first matching rule wins.

| Order | Exit | Status | Trigger |
| :--- | :--- | :--- | :--- |
| 1 | 12 | `INVALID_RECORD` | Malformed JSON, missing keys, bad types, negative or non-finite numbers, non-boolean `human_safety_screened` |
| 2 | 11 | `URGENT_HUMAN_ESCALATION` | Listed urgent phrase in notes; no free text in output |
| 3 | 10 | `PRIVACY_SCRUBBED_STRUCTURED_ONLY` | Local PII or sensitivity signal, or a non-conforming `state_or_county` (`LOCATION_UNSTRUCTURED_REDACTED`) |
| 4 | 14 | `HUMAN_SAFETY_SCREEN_REQUIRED` | Non-empty notes and `human_safety_screened` is not true |
| 5 | 13 | `MISSING_INFO_HOLD` | `MODE_COMMIT` with missing documents, assumed fields, or a queue snapshot older than 24 hours |
| 6 | 0 | `READY_FOR_CASEWORKER` | None of the above |

At exit 10, `ai_drafting_allowed` is true only when the notes are empty or `human_safety_screened` is true.

## 4. What changed in v1.2.1

- `state_or_county` accepts only empty or `UNSPECIFIED`, an exact US state, DC or territory name or postal code, or `<Region>, <ST>` with 1 to 3 alphabetic or hyphen words and a valid postal code. Anything else becomes `[REDACTED_LOCATION]` with exit 10. The grammar bounds the shape of the value. It cannot prove a region word is a real place, so a name-shaped value such as "Maria Lopez, TX" still fits.
- `--digest` emits every file name as `FILE_<10 hex characters>` (salted when `INTAKE_ANON_SALT` is set), whether or not the name contains personal information.
- Repository restructure: `core/`, `tests/`, `evals/regression_r3/`, `skills/client-intake-guardrail/`, `playbooks/`, and CI on Python 3.10, 3.11, and 3.12.
- `safety_check.py` audits every Python file in the repository, validates the schema and the skill frontmatter, and enforces UTF-8, LF, ASCII, and table-of-contents hygiene.

## 5. Threat model and claim boundaries

Enforced in code and covered by tests:

- Free-text notes never appear in the AI payload (`sanitized_notes` is always `[FREE_TEXT_OMITTED_LOCAL_ONLY]`).
- `case_ref` is always hashed into `anonymous_id`; no characters of it are echoed.
- Unrecognized document entries, field names, and unknown JSON keys are never echoed. Their content is scanned and only counted.
- Unscreened free text stops at exit 14 without relying on keyword matching.
- Source files contain no network, process, or dynamic-execution constructs outside the audited allowances. This is a static check, not a sandbox.

Human or organizational boundaries the code cannot enforce:

- The honesty of `human_safety_screened` and `field_provenance`.
- Staff bypassing the tool and pasting raw notes into an AI assistant.
- Keeping high-risk clinical and emergency channels out of AI drafting.
- Retention, access control, and storage of source records and the audit log.
- Whether the organization's AI policy permits even the structured payload to be used in an AI account.

Not established: real-client safety, HIPAA or other legal compliance (applicability depends on the organization and the data), usability with staff, or effectiveness. The `n >= 30` pilot figure in `playbooks/staff_playbook_4cs.md` is a proposed minimum, not a derived sample size. In `--digest`, duplicate cases are skipped by hashed case reference (first sorted file wins), except urgent records, which are never skipped.

## 6. Repository layout

- `core/intake_guardrail.py` and `core/intake_record.schema.json`: the gate and its documentation contract.
- `samples/`: seven synthetic samples, 01 to 07: six JSON scenarios (01 pass, 02 hold, 03 PII, 04 urgent, 05 repeat gap, 07 unscreened) and 06, a Markdown case study.
- `skills/client-intake-guardrail/SKILL.md`: an agentskills.io formatted skill for the drafting step. It does not bundle the script.
- `tests/test_demo.py`: unit and adversarial tests. `evals/regression_r3/`: black-box suite.
- `playbooks/`: staff playbook, supervisor answer key, Claude Project instructions. `docs/` is intentionally unused.
- `core/mcp_server.py`: local stdio MCP server wrapping the guardrail. `mcp/`: IT security manifest and a client config example. `tests/test_mcp_server.py`: protocol and adversarial tests.
- `safety_check.py` and `.github/workflows/ci.yml` (each job also writes the safety JSON and test summaries to the run summary page).
- `LICENSE`: Apache License 2.0 text. No copyright holder line has been added; the repository owner should set one.

## 7. Sources for external statements

- Anthropic's Claude for Nonprofits plugin and its 14 skills in four areas: https://claude.com/solutions/nonprofits
- The donor test (green, yellow, red) as described in a third-party setup guide, not Anthropic's own text: https://gadellnet.com/claude-for-nonprofits/
- The 4D Framework (Delegation, Description, Discernment, Diligence): https://academy.claude.com/collections/nonprofits
- The Agent Skills frontmatter fields: https://agentskills.io/specification

## 8. Local MCP server (stdio)

`core/mcp_server.py` lets a local AI client (for example Claude Desktop or Claude Code) call the guardrail as two tools over the MCP stdio transport: `triage_intake_record` and `run_queue_sensor_digest`. It speaks newline-delimited JSON-RPC 2.0, advertises protocol revision 2025-06-18, uses only the standard library, and writes only JSON-RPC messages to stdout (diagnostics go to stderr, as the transport rules require).

```bash
python core/mcp_server.py --allowed-dir /path/to/intake_exports [--audit-log /path/to/audit.jsonl]
```

Boundaries:

- **Structured-only output.** Responses never contain free text, unknown fields, or raw identifiers, and error messages are fixed text.
- **Digest confinement.** Without `--allowed-dir`, digest calls are refused. With it, a target must resolve (symlinks followed) inside that directory; parent-directory components and symlinked `.json` files that point outside are refused, and errors never include paths. A local user who can change the folder while the server runs could race the check.
- **Annotations are not controls.** The MCP specification says clients must treat tool annotations such as `readOnlyHint` as untrusted unless the server is trusted. The server sets them accurately (they turn false when `--audit-log` is used) but the controls are the code paths, which IT should review.
- **IT approval first.** `mcp/mcp-security-manifest.json` lists what a named reviewer must approve before the command is enabled. `mcp/claude_desktop_config.example.json` is a template with placeholders for the script path, `--allowed-dir`, and `INTAKE_ANON_SALT`.
- **Not established.** Compatibility with any particular client or with MCP revisions newer than 2025-06-18, independent security review, and real-client safety. The server trusts the process that launches it.
- **Browser-only workstations.** A locked-down workstation that can only use a browser cannot launch a local stdio command. Those users need a browser-based approach (planned for a later PR) instead of this server.
