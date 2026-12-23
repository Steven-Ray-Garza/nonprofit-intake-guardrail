# Contributing

Thank you for helping. This is a small, deliberately bounded project, so a few rules keep it that way.

## Ground rules

- Standard library only for Python. No network, process, or dynamic-execution constructs outside what `safety_check.py` allows.
- `docs/` stays zero-network: no external scripts, styles, fonts, images, or URLs, and the Content Security Policy meta tag stays exactly as it is.
- Use synthetic data only. Never add a real name, record, or export to a sample, test, issue, or pull request.
- Every text file is UTF-8, LF line endings, ASCII only (no emoji, curly quotes, or long dashes). Markdown over 100 lines needs a `## Table of Contents` in its first 30 lines.
- Do not add claims the evidence does not support. Passing tests are not evidence of real-client safety or legal compliance.

## Before you open a pull request

```bash
python safety_check.py
python -m unittest discover -s tests
python evals/regression_r3/test_known_defects_r3.py
python evals/differential_parity.py
python evals/surge_replay.py
python evals/mutation_audit.py
node --check docs/app.js
node --check docs/guardrail_browser.js
```

The parity run and `node --check` need Node.js 20 or later. If you change gate behavior, change the Python and the JavaScript mirror together and add a test that fails without the change. The `PRESETS_BEGIN` to `PRESETS_END` block in `docs/app.js` must stay identical to the five matching files in `samples/`.

## Pull requests

- Keep each pull request to one purpose and say which of the commands above you ran.
- Link a test or a sample for any behavior change.
- CI runs on Python 3.10, 3.11, and 3.12, plus the assurance workflow. All of it must pass.
