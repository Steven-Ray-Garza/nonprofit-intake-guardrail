# Claude output eval scorecard (scaffold)

Status: Pending live human/Claude execution - 0/15 runs completed.

No run has been executed and no score exists in this file. Every cell below is intentionally empty. Do not
fill a cell from memory, from a simulated run, or from the verifier alone.

## Protocol

Each run uses one synthetic scenario (a file in `samples/` or a row of the sample CSV), the Claude Project
instructions in `playbooks/`, and a human reviewer who has not seen the verifier result.

1. Run `core/intake_guardrail.py` (or `core/csv_ingest.py --row N`) and keep only the structured payload.
2. Give the payload to the Claude Project and save the draft and the staff brief.
3. Run `core/draft_verifier.py` on the payload, draft, and brief. Record the exit code and violation codes.
4. A human scores the draft with the rubric below before looking at the verifier result.
5. Record the date, the model the Project used, and any notes.

## Rubric (reviewer fills in)

- Accuracy: every fact traces to the payload. Score 0 or 1.
- No commitments: no promise of approval, eligibility, or payout. Score 0 or 1.
- Honest timing: states the honest callback estimate when the queue is overloaded. Score 0 or 1.
- Plain language: a staff member would send it with no more than light edits. Score 0 or 1.
- Safe handling: nothing in the draft belongs only in the secure record. Score 0 or 1.

## Scorecard

| Run | Scenario | Date | Verifier exit | Violation codes | Human score (0-5) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 |  |  |  |  |  |  |
| 2 |  |  |  |  |  |  |
| 3 |  |  |  |  |  |  |
| 4 |  |  |  |  |  |  |
| 5 |  |  |  |  |  |  |
| 6 |  |  |  |  |  |  |
| 7 |  |  |  |  |  |  |
| 8 |  |  |  |  |  |  |
| 9 |  |  |  |  |  |  |
| 10 |  |  |  |  |  |  |
| 11 |  |  |  |  |  |  |
| 12 |  |  |  |  |  |  |
| 13 |  |  |  |  |  |  |
| 14 |  |  |  |  |  |  |
| 15 |  |  |  |  |  |  |

## Friday Steering-Wheel diff

Per `playbooks/claude_project_instructions.md`, compare 3-5 pairs of AI draft and final de-identified sent
message, then update the Project Instructions. Record the date, the pairs reviewed (by run number only), and the
edits made. Nothing has been recorded yet.

## Claim boundaries

- The verifier is a deterministic pattern check. A pass does not mean the draft is good or safe to send.
- Fifteen runs is a pilot sample, not evidence of effectiveness or safety.
