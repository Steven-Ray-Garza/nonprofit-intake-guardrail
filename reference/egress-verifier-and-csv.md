# Egress verifier and CSV adapter

Back to the [README](../README.md).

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
