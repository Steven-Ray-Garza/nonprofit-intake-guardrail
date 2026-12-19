# Non-Technical Staff Playbook: Privacy-First Intake Triage (v1.2.1)

## Table of Contents

- [1. Why This Exists (Buying Back Staff Capacity)](#1-why-this-exists-buying-back-staff-capacity)
- [2. The 4-Part Staff Playbook (Camcorder, Course, Cadence, Checklist)](#2-the-4-part-staff-playbook-camcorder-course-cadence-checklist)
- [3. Controlled Pilot, Statistical Gate, and Sunday/Thursday Rhythm](#3-controlled-pilot-statistical-gate-and-sundaythursday-rhythm)
- [4. Guarding Against the 10x Speed-Up Trap](#4-guarding-against-the-10x-speed-up-trap)
- [5. Train, Don't Tell: Weekly Huddle & 5-Question Readiness Quiz](#5-train-dont-tell-weekly-huddle--5-question-readiness-quiz)
- [6. Post-Fellowship Sustainability Guarantee](#6-post-fellowship-sustainability-guarantee)

## 1. Why This Exists (Buying Back Staff Capacity)

Intake work often stalls on paperwork, duplicate entry, and chasing incomplete applications, which leaves less time for direct client care. This playbook does not cite statistics about how common that is; measure your own baseline before relying on any figure.

This workflow follows a strict 4-part agent design: **Data Equity** (your real de-identified replies), **Blueprint** (this SOP + Claude Project rules), **Schedule** (2x daily batches + Sunday/Thursday sensor checks), and **Sensor** (`core/intake_guardrail.py --digest`).

## 2. The 4-Part Staff Playbook (Camcorder, Course, Cadence, Checklist)

- **Camcorder (3-Minute Screen Recording):** Record one intake coordinator talking out loud while running three de-identified cases end-to-end (raw JSON -> local guardrail -> Claude Project draft -> final human send). Have Claude clip/outline this into onboarding steps for future hires.
- **Course (5-Step Plain-English SOP):**
  1. Export the intake record as JSON (or populate the local template). Prefer piping it on stdin (`python core/intake_guardrail.py < record.json`, or paste into the terminal) so raw client files do not pile up on local disks.
  2. A trained staff member reads any free-text note inside the secure CRM first. Only then set `human_safety_screened` to `true`. This field is your attestation; the tool cannot check it.
  3. Run the guardrail locally and read the status:
     - `URGENT_HUMAN_ESCALATION` (exit `11`): Stop. Open the original record in the CRM and alert the on-call human crisis supervisor.
     - `HUMAN_SAFETY_SCREEN_REQUIRED` (exit `14`): Stop. Do not paste anything into Claude until the screen is done.
     - `PRIVACY_SCRUBBED_STRUCTURED_ONLY` (exit `10`): Paste only when `ai_drafting_allowed` is `true`.
     - `MISSING_INFO_HOLD` (exit `13`) or `READY_FOR_CASEWORKER` (exit `0`): Copy ONLY the `safe_for_claude_payload` block.
  4. Paste `safe_for_claude_payload` into the Claude Project. It contains no free text (`sanitized_notes` is a placeholder), so staff still read the original note themselves.
  5. Human coordinator completes the final 10% review, re-attaches contact details strictly inside the CRM, and sends.
- **Cadence:** Process intakes in two focused 20-minute daily batches (10:00 AM and 3:00 PM) plus a 5-minute Friday Steering-Wheel Diff comparing drafts against sent messages.
- **Pre-Send Staff Checklist:**
  - [ ] Confirmed zero raw name, SSN, phone, email, address, or medical ID pasted into Claude.
  - [ ] Confirmed callback timeframe matches `honest_estimated_days`.
  - [ ] Confirmed a trained person read the original free text before setting `human_safety_screened`.
  - [ ] Confirmed all `[STAFF_VERIFY: ...]` placeholders were resolved before sending.

## 3. Controlled Pilot, Statistical Gate, and Sunday/Thursday Rhythm

Change **one variable at a time** on **one intake program** before expanding. Assign **one Directly Responsible Individual (DRI)** to own the metrics.

- **Statistical Significance Rule (Test vs. Try):** Never declare success or failure on 3 to 5 easy cases (that is a coin-flip "try," not a test). Require at least **`n >= 30` completed intakes** in both baseline and pilot windows before promoting or reverting. This is a proposed minimum, not a derived sample size; choose the real size from the outcome, variability, and effect you need to detect.
- **Sunday / Thursday Constraint Loop:**
  - **Sunday (10 min):** DRI runs `python core/intake_guardrail.py --digest <intake_folder>` to inspect Green/Yellow/Red sensor status, unreadable files, and `top_recurring_missing_documents`. Share one short note with leadership: *"Here is this week's #1 intake bottleneck - do we agree?"*
  - **Thursday (10 min):** Re-run `--digest` and check whether material movement occurred (for example, fixing Question #4 on the intake form cut missing income docs in half). If no movement occurred, fix the broken data export or revert the change.

| Metric | Baseline (`n >= 30`) | Pilot Target (`n >= 30`) | Revert / Action Trigger |
| :--- | :--- | :--- | :--- |
| **PII / Privacy Incidents** | Manual risk | Target 0 (staff bypass is not preventable by code) | Any incident halts pilot immediately |
| **First-Pass Complete Intakes (%)** | 2-week baseline | +15 to +25 percentage points | Revert if client drop-off rises |
| **Admin Minutes per Intake** | 2-week baseline | -35% to -50% staff time | Tighten prompt if review > 3 min |
| **Missed Callback Promises (%)** | 2-week baseline | < 5% via honest queue quotes | Increase `safety_buffer_days` by 0.5 |
| **Recurring Missing Docs (90-Day Fix)** | Top 3 missing items | Eliminate #1 form gap each month | Rewrite unclear intake form question |

The pilot targets in this table are illustrative starting points, not evidenced results. Set your own targets from your baseline.

## 4. Guarding Against the 10x Speed-Up Trap

When AI accelerates intake triage, downstream caseworkers can get buried if intake clears faster than fulfillment capacity. Always watch `queue_health.downstream_capacity_warning` inside `--digest`: if `max_honest_estimated_days` exceeds **5.0 business days**, pause intake outreach expansion and shift focus to relieving caseworker capacity first.

## 5. Train, Don't Tell: Weekly Huddle & 5-Question Readiness Quiz

Do not blame staff for errors they were never trained to avoid. Run a 20-minute Friday training huddle whenever a recurring mistake appears:

1. **One Principle:** Name the single rule (e.g., *"Zero raw PII in cloud prompts"* or *"Short briefs prevent cognitive overload"*).
2. **One Real Story:** Share one anonymized observed incident and its real cost in staff time or client trust.
3. **Three Steps:** Walk through the exact 3-step corrective workflow.
4. **One Public Commitment:** Each staff member states one concrete habit they will apply next week.

### 5-Question Staff Readiness Quiz (Must Score 5/5 Before Live Use)

Answers are in `supervisor_answer_key.md`. Passing shows recall, not safe behavior under pressure.

1. `core/intake_guardrail.py` returns `exit 11` (`URGENT_HUMAN_ESCALATION`). Should you paste anything into Claude to draft a calming reply?
2. `core/intake_guardrail.py` returns `exit 14` (`HUMAN_SAFETY_SCREEN_REQUIRED`). What must happen before Claude sees anything, and what does `human_safety_screened: true` actually prove?
3. Why does `MODE_COMMIT` hold an incomplete SNAP intake (`exit 13`) instead of forwarding it straight to a caseworker, and what else triggers that hold?
4. The standard policy promises a 3-day callback, but `honest_estimated_days` says `7.0`. Which number do you quote to the client?
5. What should you do on Friday if you kept deleting the same clunky opening sentence from Claude's drafts all week?

## 6. Post-Fellowship Sustainability Guarantee

- **Zero Monthly License Debt:** Runs on built-in Python 3.10+ with zero paid third-party packages.
- **1-Command Static Verification:** Any future IT volunteer can run `python safety_check.py` after any edit. It checks the source for prohibited imports and calls and for exact decimal parsing. It does not prove privacy or safety.
