## Summary
Describe the change and the specific leakage rule, CLI command, or repository hygiene issue it addresses.

## Verification
- [ ] Ran full local test suite: `python3 -W error::DeprecationWarning -m unittest discover -s tests -p "test_*.py" -v`
- [ ] Verified `-O` mode compatibility (no security invariants relying on `assert`)
- [ ] Confirmed zero external runtime dependencies (Python 3 stdlib only)
- [ ] Added or updated regression tests covering both benign and adversarial inputs

## Scope & Hygiene
- Single focused PR per repository discipline followed.
- No secrets, personal emails, or grant-application prose included in code PRs.
