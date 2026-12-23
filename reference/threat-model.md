# Threat model and claim boundaries

Back to the [README](../README.md).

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
