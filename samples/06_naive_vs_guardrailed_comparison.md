# Case Study: Prompt-Only Intake vs. Local Guardrail (v1.2.1)

## Table of Contents

- [1. Prompt-Only Failure Modes](#1-prompt-only-failure-modes)
- [2. What v1.2 Changes](#2-what-v12-changes)
- [3. Side-by-Side Results on the Samples](#3-side-by-side-results-on-the-samples)

## 1. Prompt-Only Failure Modes

When a coordinator pastes raw notes into an LLM with a polite system prompt, four predictable failures occur:

1. **Privacy exposure before the prompt runs:** identifiers leave the laptop the moment they are pasted.
2. **Silent guessing on missing documents:** the draft sounds complete while the file is not.
3. **Broken wait-time promises:** a static policy number is repeated while the queue is deeper.
4. **Probabilistic crisis handling:** a prompt asked to refuse urgent notes has an unacceptable failure margin.

## 2. What v1.2 Changes

v1.1 scrubbed free text with pattern matching and then sent it on. Testing showed that approach fails open on spaced SSNs, slash phones, unlabeled dates, short names, and paraphrased distress. v1.2 removes the hazard at the boundary instead: free text is never included in the AI payload, `case_ref` is always hashed, and any free text not marked `human_safety_screened` stops at exit 14. Pattern detection remains as a secondary signal only.

## 3. Side-by-Side Results on the Samples

| Sample | Prompt-only risk | v1.2 result |
| :--- | :--- | :--- |
| 01 Complete food assistance | Mixes raw notes and static timelines | `exit 0`, honest `2.8`-day estimate, structured payload only |
| 02 Incomplete SNAP application | Forwards an incomplete file; promises `3.0` days against a `5.5`-day backlog | `exit 13`, lists 2 missing documents, quotes `7.0` days |
| 03 Veteran intake with PII | Sends name, SSN, DOB, phone, email, address, VA file number | `exit 10`, structured payload only, AI drafting blocked until a human screen is attested |
| 04 Urgent self-harm note | Model may draft a reply | `exit 11`, no free text in output, `ai_drafting_allowed: false` |
| 05 Repeat housing gap | Seen as a one-off | `exit 13`; `--digest` shows income verification missing twice |
| 07 Unscreened free text | Nothing stops it | `exit 14`, fails closed without any keyword match |

These are synthetic samples. They show the control flow, not real-client safety.
