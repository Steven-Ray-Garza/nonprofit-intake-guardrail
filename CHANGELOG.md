# Changelog

All notable changes to this project are recorded here. Entries above v1.2.1 are listed by pull request. This project has no tagged releases yet.

## Unreleased

- Docs: shorter README that leads with the live simulator, two Mermaid diagrams, and detailed documentation moved to `reference/`. Added `SECURITY.md`, `CONTRIBUTING.md`, issue templates, a pull request template, and a link-integrity test for Markdown files.
- Pull request 7: labeled CSV file input, visible Mode control in the scenario strip, calmer neutral badge, a meta description, and `safety_check.py` audits for reserved CSS heights and workflow outputs.
- Pull request 6: fixed initial layout shift, matrix wrapping, and a Pages artifact name collision on workflow re-runs.
- Pull request 5: enterprise console layout for the simulator, a trust bar, a local favicon with an SVG audit, and GitHub Actions bumped to Node 24 majors.
- Pull request 4: zero-network Glass-Box simulator, Python-to-JavaScript parity harness, 1,000-case surge replay, 8-mutant audit, and the assurance and Pages workflows.

## v1.2.1

- `state_or_county` accepts only empty or `UNSPECIFIED`, an exact US state, DC or territory name or postal code, or `<Region>, <ST>` with 1 to 3 alphabetic or hyphen words and a valid postal code. Anything else becomes `[REDACTED_LOCATION]` with exit 10. The grammar bounds the shape of the value. It cannot prove a region word is a real place, so a name-shaped value such as "Maria Lopez, TX" still fits.
- `--digest` emits every file name as `FILE_<10 hex characters>` (salted when `INTAKE_ANON_SALT` is set), whether or not the name contains personal information.
- Repository restructure: `core/`, `tests/`, `evals/regression_r3/`, `skills/client-intake-guardrail/`, `playbooks/`, and CI on Python 3.10, 3.11, and 3.12.
- `safety_check.py` audits every Python file in the repository, validates the schema and the skill frontmatter, and enforces UTF-8, LF, ASCII, and table-of-contents hygiene.
