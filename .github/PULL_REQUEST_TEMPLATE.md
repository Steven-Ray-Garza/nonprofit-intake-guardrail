## What and why

## Checks run

- [ ] `python safety_check.py`
- [ ] `python -m unittest discover -s tests`
- [ ] `python evals/regression_r3/test_known_defects_r3.py`
- [ ] Parity, surge replay, and mutation audit (if gate or `docs/` behavior changed)

## Boundaries

- [ ] Synthetic data only; no real personal information anywhere in this change
- [ ] Standard library only; `docs/` still zero-network and the CSP meta tag is unchanged
- [ ] ASCII, LF line endings
- [ ] No claim added that the evidence does not support
