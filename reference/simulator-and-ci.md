# Glass-Box simulator and assurance CI

Back to the [README](../README.md).

The `docs/` folder is a static page that shows the guardrail working in three panes, under a slim trust bar and a strip of five scenario buttons that match `samples/01` to `04` and `07` (each button shows its exit code and an outcome dot): a local staff vault (the intake form and a CSV picker), a fail-closed interlock (a Red/Yellow/Green badge, a five-stage gate pipeline in the real precedence order, a privacy firewall matrix that reads each field's disposition from the keys the gate actually put in the payload, and a collapsible live SHA-256 of the case reference), and the cloud payload terminal with an egress verifier sandbox. The **Copy Safe Payload for Claude** button sits in the payload terminal header and stays disabled whenever `ai_drafting_allowed` is false. The page makes no network calls: its Content Security Policy sets `connect-src 'none'`, it loads no external scripts, styles, fonts, or images, and `safety_check.py` audits `docs/` (HTML, JavaScript, CSS and SVG) for those rules.

Live URL: https://steven-ray-garza.github.io/nonprofit-intake-guardrail/ (deployed by `pages.yml` on every push to `main`). To use the page offline, open `docs/index.html` from a local checkout.

## 30-second walkthrough

1. Open the page and click the first scenario button. The badge is green, the payload shows `sanitized_notes` as `[FREE_TEXT_OMITTED_LOCAL_ONLY]`, and the copy button is enabled.
2. Click the fourth preset (urgent self-harm note). The badge turns red, the exit code is 11, the copy button is disabled, and every row of the firewall matrix reads BLOCKED (NO PAYLOAD).
3. Click the third and fifth presets. Exit 10 (privacy scrub) and exit 14 (unscreened free text) also block the copy button, and the matrix rows read BLOCKED (NOT RELEASED).
4. Go back to the first preset and click **Load Hallucinated Draft** in the right pane. The verifier lists `COMMITMENT_APPROVED` and `CURRENCY_MISMATCH`. **Load Compliant Draft** passes.
5. Pick the second preset and move the backlog slider. The honest callback estimate in the payload changes with it.
6. Choose `samples/sample_foodbank_google_form_export.csv` in the CSV box. Pick a row to inspect it, for example row 12, which is the urgent one.

## Assurance CI

`.github/workflows/assurance.yml` runs on every pull request and every push to `main`, using Python 3.12 and Node.js 20. It writes results to a temporary evidence file outside the repository and uploads it as an artifact.

| Check | What it shows |
| :--- | :--- |
| `node --check` on both `docs/*.js` files | The browser code parses |
| `evals/differential_parity.py` | The JavaScript mirror matches the Python code on the same vectors (`r3` cases, samples, seeded fuzz, Unicode and currency egress vectors, hashes, CSV) |
| `evals/surge_replay.py` | A deterministic 1,000-case surge: zero PII leaks, duplicates skipped, duplicate urgent records kept, within a time budget |
| `evals/mutation_audit.py` | Eight single-line security regressions, each applied to a temporary copy, are caught by the real test suites |

`.github/workflows/pages.yml` publishes `docs/` through GitHub Pages and runs on pushes to `main` and manual dispatch.

## Claim boundaries

- The page is a synthetic demonstration. Do not enter real client information. It does not replace running the local Python script and grants no approval.
- The JavaScript is a mirror. Parity is shown only for the vectors the parity run covers; exotic Unicode digits, exotic case folding, and decimals beyond 28 digits are not exercised.
- CI does not run a browser: it runs `node --check` and the parity harness only. Browser behavior was checked in headless Chromium during development, and the maintainer reported these results from one run against the live page on 2026-12-22: Lighthouse Performance 100, Accessibility 100, Best Practices 100, SEO 91, Agentic Browsing 2 of 3, cumulative layout shift 0, and no console errors. CI does not reproduce those scores, and no screen-reader test has been done. The palette contrast ratios were calculated.
- The pipeline and the firewall matrix explain the mirrored logic for synthetic records. The CI summary in the top bar is static text written at merge time; the page does not compute or verify it.
- The mutation audit measures eight chosen regressions, not every possible one. Throughput numbers from the surge replay are not evidence of real-world capacity.
- Pattern detection is a secondary signal, not de-identification. `human_safety_screened` and `field_provenance` are declarations nothing can verify, so ticking the screened box in the simulator changes the result by design.
- Passing tests are not evidence of real-client safety, HIPAA or other legal compliance, usability with staff, or effectiveness.
