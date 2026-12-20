# Security Policy

## Scope

gyrescope is an **offline analysis tool**. It reads one JSONL file
(or stdin), analyzes it in memory, and writes one report to stdout.
It does not:

- make network connections (enforced by tests with socket/DNS sabotage);
- spawn subprocesses or execute dynamic code (enforced by AST scans);
- write to the filesystem (the only write path is the explicit
  `gyrescope sample -o <file>` opt-in, guarded by `--force`);
- transmit, store, or persist anything it is shown.

## Reporting

Report vulnerabilities by opening a GitHub issue on this repository, or
contact the maintainer via the GitHub profile. Please include a minimal
reproducing transcript and the exact command line. Do not include real
credentials in reports — transcripts containing secrets should be
redacted before sharing.

## Data handling model

- **Arguments are opaque data.** Tool names and argument values are
  canonicalized and hashed; they are never executed, followed, fetched,
  or written to disk.
- **Reports are privacy-preserving.** Evidence previews show key names and
  12-hex value hashes, never raw values, so a transcript containing
  credentials produces a report that does not amplify them.
- **Bounded by design.** Input bytes, event count, line length, detector
  windows and comparison budgets are all capped by policy; the engine
  cannot be pushed into unbounded work by a hostile transcript.

## Known limitations (honest list)

- Exact-cycle detection covers periods up to `cycle.max_period` (default 8)
  with interleaved noise breaking periodicity — by design; the `fuzzy` and
  `repeat` detectors cover the near-miss space instead.
- The fuzzy detector compares bounded-length signatures under a comparison
  budget; exhaustion is reported honestly as a note in the report.
- JSON duplicate keys and NaN/Infinity are treated as malformed rather
  than interpreted — transcripts produced by tools that emit them will be
  partially skipped (and the skips counted in the report).

No security certification is claimed or implied. The offline-enforcement
tests are regression guards, not formal proofs.

## Skill Foundry preflight note

The Skill Foundry preflight reports one accepted MINOR finding (PF-18,
"no install-time execution") on the `pip install` lines in README.md,
CONTRIBUTING.md and ci.yml. Those lines *are* the documented, reviewed
installation instructions — precisely where the check's own guidance says
dependency installs belong — and CI executes them only at build time, not
at runtime. The engine itself has no install hooks, no setup.py code
execution, and no runtime installation path.
