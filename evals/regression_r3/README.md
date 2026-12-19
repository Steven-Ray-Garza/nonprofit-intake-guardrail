# Regression suite r3

Black-box tests for `core/intake_guardrail.py`. They run the CLI as a subprocess and never edit the repository.

Run: `python evals/regression_r3/test_known_defects_r3.py`

Coverage: controls C01-C04; defects D01-D03, D05-D14 (D04, an undashed SSN, was never a defect); P07 as D15 (unstructured `state_or_county` redacted with exit 10) and D16 (arbitrary file names hashed in `--digest`); claim boundaries B01-B03.

Boundaries characterized, not closed: declared `field_provenance` is unverified (B01); `human_safety_screened` is an unverified operator assertion (B02); a name-shaped region such as "Maria Lopez, TX" fits the location grammar because the grammar bounds shape, not meaning (B03).

Not covered: staff bypassing the tool, retention and access control of source records and the audit log, names in fields the tool does not inspect, real-client or legal evaluation. Passing is not evidence of production readiness, HIPAA compliance, or field effectiveness.
