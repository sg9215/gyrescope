# Contributing

Thanks for considering a contribution. This project is deliberately small
and strict; the fastest way to get a patch merged is to respect its
invariants.

## Ground rules

1. **Zero runtime dependencies.** The engine is stdlib-only by design.
   `tests/test_offline.py` enforces an import allowlist; a patch that adds
   a third-party import will fail CI by construction.
2. **Offline forever.** No network calls, no subprocesses, no dynamic
   code execution. The AST-level bans in `tests/test_offline.py` are the
   contract.
3. **Determinism.** Same input, same bytes out. Do not add timestamps,
   dict-ordering dependence, or locale-dependent formatting to reports.
4. **Honest failure.** New code paths must report what they skipped,
   capped, or could not analyze — never silently succeed.
5. **Tests for every behavior change**, including adversarial cases:
   malformed input, boundary thresholds, and resource-bounding for any
   new loop.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
pip install -r requirements-dev.txt
pytest -q            # full suite
python demo/run_demo.py   # end-to-end selfcheck
```

## Pull requests

- Keep patches focused; one behavior change per PR.
- Update `CHANGELOG.md` and, when behavior changes, `README.md` and
  `SECURITY.md`.
- CI must be green before review; reviewers may ask for the exact test
  output rather than trusting the badge.
