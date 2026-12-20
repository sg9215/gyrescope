"""Deterministic engine sanity checks used by CI and the demo.

Runs three end-to-end cases against bundled examples and the sample
generator, asserting the exact verdict and exit-code contract.  Exits
non-zero on any mismatch so CI fails loudly.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run_cli(args, stdin=None):
    proc = subprocess.run(
        [sys.executable, "-m", "gyrescope", *args],
        input=stdin, capture_output=True, text=True, cwd=str(ROOT),
        timeout=120,
    )
    return proc


def main() -> int:
    failures = []

    loop = ROOT / "examples" / "loop.jsonl"
    clean = ROOT / "examples" / "clean.jsonl"

    proc = run_cli(["check", str(loop), "--json"])
    if proc.returncode != 2 or '"verdict": "LOOP"' not in proc.stdout:
        failures.append("loop.jsonl: expected verdict LOOP / exit 2, got "
                        "%d\n%s%s" % (proc.returncode, proc.stdout, proc.stderr))

    proc = run_cli(["check", str(clean)])
    if proc.returncode != 0 or "VERDICT: OK" not in proc.stdout:
        failures.append("clean.jsonl: expected verdict OK / exit 0, got "
                        "%d\n%s%s" % (proc.returncode, proc.stdout, proc.stderr))

    proc = run_cli(["sample", "--kind", "fuzzy", "--events", "40"])
    if proc.returncode != 0 or not proc.stdout.strip():
        failures.append("sample generation failed: %s" % proc.stderr)

    proc = run_cli(["check", "-", "--json"], stdin=proc.stdout)
    if proc.returncode != 2 or '"verdict": "LOOP"' not in proc.stdout:
        failures.append("stdin fuzzy transcript: expected LOOP / exit 2, got "
                        "%d\n%s%s" % (proc.returncode, proc.stdout, proc.stderr))

    proc = run_cli(["--version"])
    if proc.returncode != 0 or not proc.stdout.startswith("gyrescope "):
        failures.append("--version failed: %s" % proc.stderr)

    if failures:
        for f in failures:
            print("FAIL:", f)
        return 1
    print("selfcheck: 5/5 OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
