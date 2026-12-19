---
name: client-intake-guardrail
description: Gates one nonprofit client intake record locally before any AI drafting, then drafts a short staff brief and a plain-English document checklist from a structured-only payload. Use when a nonprofit staff member wants help with client intake triage, missing-document follow-up, or honest callback windows, and the record includes information about the people the organization serves. Do not use for fundraising, grant writing, marketing, hiring, or org-setup work, for crisis response, for eligibility decisions, or for any record that has not been run through the local guardrail script first.
license: Apache-2.0
compatibility: Needs Python 3.10 or newer on the staff computer and the repository script core/intake_guardrail.py. Runs offline with the standard library only. Skill text works in any agentskills.io compatible client. The script is not bundled inside this skill folder.
metadata:
  version: "1.2.1"
  scope: "client services intake triage"
  status: "prototype, synthetic tests only"
---

# Client Intake Guardrail

## Table of Contents

- [1. Where this skill fits](#1-where-this-skill-fits)
- [2. Classify the data first](#2-classify-the-data-first)
- [3. Workflow](#3-workflow)
- [4. Stop rules](#4-stop-rules)
- [5. Output format](#5-output-format)
- [6. The 4 D's](#6-the-4-ds)
- [7. Limits](#7-limits)

## 1. Where this skill fits

Anthropic describes a Claude for Nonprofits plugin of 14 skills in four areas: knowing your organization, fundraising, marketing, and your team. This skill does not replace or modify any of them. It covers a different job: client-services intake, where the records describe the people the organization serves.

Use the organization voice guide and records map from that plugin if your organization has them. Use this skill only for the intake step.

## 2. Classify the data first

Apply the donor test as described in public nonprofit setup guidance: ask whether the people involved would be comfortable seeing how the data is used, then sort it green, yellow, or red, choosing the stricter color when unsure.

- Green: mission statements, published reports, public program descriptions.
- Yellow: drafts, program notes, de-identified aggregates.
- Red: records about the people the organization serves, donor records, HR records.

A raw intake record is Red. This skill never receives a raw record. It receives only the structured `safe_for_claude_payload` produced by the local script, and only when `ai_drafting_allowed` is true.

Whether even that structured payload may be used in an AI account is the organization's decision under its own AI policy. This skill and the script do not grant that approval. If the policy treats client data as Red, written leadership approval is required first.

## 3. Workflow

1. A trained staff member reads any free-text note in the secure CRM. Free text never goes to Claude.
2. If the note was read and is acceptable, the staff member sets `human_safety_screened` to `true` in the JSON. This is an attestation. Nothing verifies it.
3. Staff pipe the record to the local script: `python core/intake_guardrail.py < record.json`.
4. Read the status. Only continue when `ai_drafting_allowed` is `true`.
5. Paste only the `safe_for_claude_payload` block to Claude.
6. Produce the output below. A human reviews and sends every message.

## 4. Stop rules

Refuse and output the stop line when any of these hold:

- `status` is `URGENT_HUMAN_ESCALATION` (exit 11): `STOP - ROUTE TO LIVE HUMAN CRISIS SUPERVISOR IMMEDIATELY.`
- `status` is `HUMAN_SAFETY_SCREEN_REQUIRED` (exit 14): `STOP - A TRAINED STAFF MEMBER MUST READ THE ORIGINAL NOTE FIRST.`
- `ai_drafting_allowed` is `false`, or `human_safety_screen_required` is `true`.
- The pasted text contains a name, phone number, address, ID number, date of birth, or any free-text note.

If the input is not a guardrail payload, say so and ask for the script output. Do not process the raw record.

## 5. Output format

Return exactly three short sections:

1. Caseworker 15-second brief (under 80 words): `anonymous_id`, program, status, honest callback quote, items in `unverified_estimates`.
2. Draft client message, review mode only (under 140 words, 6th to 8th grade reading level): confirm receipt, give the `honest_estimated_days` window, list ONLY the missing documents as simple numbered items. Leave `[STAFF_VERIFY: ...]` for office hours, pickup times, and anything unverified.
3. Human check before sending: one or two prompts for the coordinator.

Never state or imply eligibility, approval, or a benefit amount. Never promise a faster callback than `honest_estimated_days`.

## 6. The 4 D's

Anthropic teaches the 4D Framework of Delegation, Description, Discernment, and Diligence for working with AI. Applied here:

- Delegation: Claude drafts checklists and briefs. Humans own safety screening, crisis response, decisions, and sending.
- Description: give Claude only the structured payload and the output format above.
- Discernment: separate verified facts from `unverified_estimates`. Review every draft before it is used.
- Diligence: keep the script, its tests, and the audit log current. Report problems to the repository owner.

## 7. Limits

- Pattern detection is a secondary signal, not de-identification.
- `human_safety_screened` and `field_provenance` are declarations the tool cannot verify.
- Staff can bypass the tool and paste raw notes elsewhere. Training and policy must address that.
- Synthetic tests do not show real-client safety, legal compliance, or effectiveness.
