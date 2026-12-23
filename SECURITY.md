# Security policy

## Scope

This repository is a synthetic demonstration. It holds no real client data and is not deployed as a service, so a "vulnerability" here means a flaw in the guardrail logic, the audits, or the static page that could let personal data, free text, or a false assurance escape.

Examples that are in scope:

- A record or draft that gets raw free text, an unhashed `case_ref`, or a recognizable identifier into `safe_for_claude_payload` or any output.
- A way to make `docs/` open a network connection, load external code, or weaken its Content Security Policy.
- A way to make `safety_check.py` or the tests pass while a prohibited construct is present.
- A way to make the MCP server read outside `--allowed-dir`.

Out of scope: staff bypassing the tool, and the honesty of `human_safety_screened` or `field_provenance`. These are documented limits in [reference/threat-model.md](reference/threat-model.md).

## Supported versions

Only the current `main` branch is supported. There are no tagged releases.

## Reporting

Use GitHub private vulnerability reporting: open the repository's Security tab and choose Report a vulnerability. Do not post exploit details or any real personal data in a public issue or pull request.

Please include the smallest synthetic record, draft, or file that reproduces the problem, the command you ran, and what you expected. Do not send real client information.

## Response

This is a one-person project with no service-level commitment. Reports are read as time allows, and confirmed issues are fixed on `main` with a regression test.
