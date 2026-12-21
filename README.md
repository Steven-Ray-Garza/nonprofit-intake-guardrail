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
- [9. Egress verifier and CSV adapter](#9-egress-verifier-and-csv-adapter)
- [10. Glass-Box simulator and assurance CI](#10-glass-box-simulator-and-assurance-ci)

## 1. Status

A bounded, offline Python 3.10+ prototype that runs before a nonprofit intake record is shared with an AI assistant. It uses the standard library only. It has been tested with synthetic records only. It has not been reviewed by an independent engineer, tested with real clients or staff, or evaluated for legal compliance. It is a demonstration, not a production system.

## 2. Quick start

```bash
python safety_check.py
python -m unittest discover -s tests -v
python evals/regression_r3/test_known_defects_r3.py
python core/intake_guardrail.py < samples/01_complete_food_assistance.json
python core/intake_guardrail.py --digest samples/
python core/csv_ingest.py --digest samples/sample_foodbank_google_form_export.csv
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
- `playbooks/`: staff playbook, supervisor answer key, Claude Project instructions.
- `core/draft_verifier.py`: deterministic egress checks on AI drafts. `core/csv_ingest.py` and `samples/sample_foodbank_google_form_export.csv`: in-memory CSV adapter and a 15-row synthetic export. `evals/claude_output_eval.md`: an empty scorecard for live runs. `tests/test_egress_and_csv.py`: their tests.
- `core/mcp_server.py`: local stdio MCP server wrapping the guardrail. `mcp/`: IT security manifest and a client config example. `tests/test_mcp_server.py`: protocol and adversarial tests.
- `safety_check.py` and `.github/workflows/ci.yml` (each job also writes the safety JSON and test summaries to the run summary page).
- `docs/`: the zero-network Glass-Box simulator (`index.html`, `styles.css`, `app.js`, `favicon.svg`, and `guardrail_browser.js`, a JavaScript mirror of the guardrail, verifier and CSV adapter).
- `evals/differential_parity.py`, `evals/surge_replay.py`, `evals/mutation_audit.py`: Python-to-JavaScript parity, a 1,000-case surge replay, and an 8-mutant audit of the test suites.
- `.github/workflows/assurance.yml` (runs the three `evals/` scripts) and `.github/workflows/pages.yml` (deploys `docs/` to GitHub Pages).
- `LICENSE`: Apache License 2.0 text. No copyright holder line has been added; the repository owner should set one.

## 7. Sources for external statements

- Anthropic's Claude for Nonprofits plugin and its 14 skills in four areas: https://claude.com/solutions/nonprofits
- The donor test (green, yellow, red) as described in a third-party setup guide, not Anthropic's own text: https://gadellnet.com/claude-for-nonprofits/
- The 4D Framework (Delegation, Description, Discernment, Diligence): https://academy.claude.com/collections/nonprofits
- The Agent Skills frontmatter fields: https://agentskills.io/specification

## 8. Local MCP server (stdio)

`core/mcp_server.py` lets a local AI client (for example Claude Desktop or Claude Code) call the guardrail as three tools over the MCP stdio transport: `triage_intake_record`, `run_queue_sensor_digest`, and `verify_draft_egress`. It speaks newline-delimited JSON-RPC 2.0, advertises protocol revision 2025-06-18, uses only the standard library, and writes only JSON-RPC messages to stdout (diagnostics go to stderr, as the transport rules require).

```bash
python core/mcp_server.py --allowed-dir /path/to/intake_exports [--audit-log /path/to/audit.jsonl]
```

Boundaries:

- **Structured-only output.** Responses never contain free text, unknown fields, or raw identifiers, and error messages are fixed text.
- **Digest confinement.** Without `--allowed-dir`, digest calls are refused. With it, a target must resolve (symlinks followed) inside that directory; parent-directory components and symlinked `.json` files that point outside are refused, and errors never include paths. A local user who can change the folder while the server runs could race the check.
- **Annotations are not controls.** The MCP specification says clients must treat tool annotations such as `readOnlyHint` as untrusted unless the server is trusted. The server sets them accurately (they turn false when `--audit-log` is used) but the controls are the code paths, which IT should review.
- **IT approval first.** `mcp/mcp-security-manifest.json` lists what a named reviewer must approve before the command is enabled. `mcp/claude_desktop_config.example.json` is a template with placeholders for the script path, `--allowed-dir`, and `INTAKE_ANON_SALT`.
- **Not established.** Compatibility with any particular client or with MCP revisions newer than 2025-06-18, independent security review, and real-client safety. The server trusts the process that launches it.
- **Browser-only workstations.** A locked-down workstation that can only use a browser cannot launch a local stdio command. Those users can try the browser-based Glass-Box simulator in section 10 to see the same controls, but it is a demonstration and does not replace running the local script.

## 9. Egress verifier and CSV adapter

`core/draft_verifier.py` checks an AI-drafted message (and an optional staff brief) against a `safe_for_claude_payload` before it leaves the organization. It runs six deterministic checks and exits 0 (`EGRESS_VERIFIED`), 15 (`EGRESS_POLICY_VIOLATION`), or 12 (`INVALID_RECORD`). Violations report a code, the field, and a fixed rule description, never the draft or any matched text.

```bash
python core/draft_verifier.py --payload payload.json --draft draft.txt [--staff-brief brief.txt]
```

| Check | Fails when |
| :--- | :--- |
| Promise drift | The queue is overloaded and the draft quotes the standard callback days or omits the honest estimate (compared as decimals) |
| Commitment language | Phrases such as "you are approved", "guaranteed", or "approval is confirmed" appear |
| Currency fidelity | A dollar figure differs from `estimated_monthly_benefit_usd`, or any figure appears when it is null |
| Placeholder integrity | Unverified estimates exist and no `[STAFF_VERIFY:` marker appears |
| Readability | The draft is above grade 8.5 or 160 words, or the brief is above 90 words |
| PII echo | The guardrail's PII patterns match the draft or the brief |

`verify_draft_egress` exposes the same checks as the third MCP tool. `core/csv_ingest.py` converts a Google Forms or Salesforce-style CSV export to intake records in memory only, with `--row N CSV` for one row and `--digest CSV` for a PII-free queue digest with `ROW_<10 hex>` labels. A static audit in `safety_check.py` rejects file-writing constructs in the adapter, the verifier, and the server.

Boundaries:

- **Not a review.** These are pattern and arithmetic checks. A draft can pass all six and still be wrong or unkind. A human must read it.
- **Syllable heuristic.** The Flesch-Kincaid grade counts vowel groups and drops one trailing silent e, so it miscounts words such as "created" and "business" and can differ from other tools by a grade or more. Treat the ceiling as a coarse screen.
- **Finite lists.** Paraphrased commitments and unusual PII formats pass. Callback times are recognized only in days. Dates in a draft are flagged on purpose. Invisible characters, Unicode spaces, curly quotes, and full-width characters are normalized before the checks, but look-alike letters from other scripts are not folded.
- **Payload provenance.** The verifier cannot tell whether the payload came from the guardrail or whether drafting was permitted.
- **CSV scope.** The adapter writes nothing, but the export file stays on disk wherever it is kept and is itself sensitive. It was tested only on a synthetic export, not on real Google Forms or Salesforce files, and a name column makes every row exit 10 by design.
- **Duplicate urgent submissions.** In a CSV digest, duplicate non-urgent cases are skipped by hashed case reference, but urgent rows are never skipped, so repeated urgent submissions stay visible instead of being suppressed.
- **Evals.** `evals/claude_output_eval.md` is an empty scaffold: 0 of 15 live runs are done and no score exists.

## 10. Glass-Box simulator and assurance CI

The `docs/` folder is a static page that shows the guardrail working in three panes, under a slim trust bar and a strip of five scenario buttons that match `samples/01` to `04` and `07` (each button shows its exit code and an outcome dot): a local staff vault (the intake form and a CSV picker), a fail-closed interlock (a Red/Yellow/Green badge, a five-stage gate pipeline in the real precedence order, a privacy firewall matrix that reads each field's disposition from the keys the gate actually put in the payload, and a collapsible live SHA-256 of the case reference), and the cloud payload terminal with an egress verifier sandbox. The **Copy Safe Payload for Claude** button sits in the payload terminal header and stays disabled whenever `ai_drafting_allowed` is false. The page makes no network calls: its Content Security Policy sets `connect-src 'none'`, it loads no external scripts, styles, fonts, or images, and `safety_check.py` audits `docs/` (HTML, JavaScript, CSS and SVG) for those rules.

Intended URL: https://steven-ray-garza.github.io/nonprofit-intake-guardrail/. The URL goes live only after this change merges to `main` and GitHub Pages is enabled in the repository settings (Source: GitHub Actions). Until then, open `docs/index.html` from a local checkout.

### 30-second walkthrough

1. Open the page and click the first scenario button. The badge is green, the payload shows `sanitized_notes` as `[FREE_TEXT_OMITTED_LOCAL_ONLY]`, and the copy button is enabled.
2. Click the fourth preset (urgent self-harm note). The badge turns red, the exit code is 11, the copy button is disabled, and every row of the firewall matrix reads BLOCKED (NO PAYLOAD).
3. Click the third and fifth presets. Exit 10 (privacy scrub) and exit 14 (unscreened free text) also block the copy button, and the matrix rows read BLOCKED (NOT RELEASED).
4. Go back to the first preset and click **Load Hallucinated Draft** in the right pane. The verifier lists `COMMITMENT_APPROVED` and `CURRENCY_MISMATCH`. **Load Compliant Draft** passes.
5. Pick the second preset and move the backlog slider. The honest callback estimate in the payload changes with it.
6. Choose `samples/sample_foodbank_google_form_export.csv` in the CSV box. Pick a row to inspect it, for example row 12, which is the urgent one.

### Assurance CI

`.github/workflows/assurance.yml` runs on every pull request and every push to `main`, using Python 3.12 and Node.js 20. It writes results to a temporary evidence file outside the repository and uploads it as an artifact.

| Check | What it shows |
| :--- | :--- |
| `node --check` on both `docs/*.js` files | The browser code parses |
| `evals/differential_parity.py` | The JavaScript mirror matches the Python code on the same vectors (`r3` cases, samples, seeded fuzz, Unicode and currency egress vectors, hashes, CSV) |
| `evals/surge_replay.py` | A deterministic 1,000-case surge: zero PII leaks, duplicates skipped, duplicate urgent records kept, within a time budget |
| `evals/mutation_audit.py` | Eight single-line security regressions, each applied to a temporary copy, are caught by the real test suites |

`.github/workflows/pages.yml` publishes `docs/` through GitHub Pages and runs on pushes to `main` and manual dispatch.

### Claim boundaries

- The page is a synthetic demonstration. Do not enter real client information. It does not replace running the local Python script and grants no approval.
- The JavaScript is a mirror. Parity is shown only for the vectors the parity run covers; exotic Unicode digits, exotic case folding, and decimals beyond 28 digits are not exercised.
- The page logic was smoke-tested against a Node stub DOM, not in a live browser. No screenshot, screen-reader or accessibility audit has been done; the palette contrast ratios were calculated, not tested in a browser.
- The pipeline and the firewall matrix explain the mirrored logic for synthetic records. The CI summary in the top bar is static text written at merge time; the page does not compute or verify it.
- The mutation audit measures eight chosen regressions, not every possible one. Throughput numbers from the surge replay are not evidence of real-world capacity.
- Pattern detection is a secondary signal, not de-identification. `human_safety_screened` and `field_provenance` are declarations nothing can verify, so ticking the screened box in the simulator changes the result by design.
- Passing tests are not evidence of real-client safety, HIPAA or other legal compliance, usability with staff, or effectiveness.
