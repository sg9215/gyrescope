# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-20

### Added

- Offline loop-audit engine for AI-agent tool-call transcripts (JSONL).
- Four bounded detectors:
  - `repeat` — sliding-window exact-signature repetition;
  - `cycle` — strict period-p tail periodicity (A,B,A,B,...);
  - `fuzzy` — same-tool near-duplicate detection via token Jaccard with a
    comparison budget;
  - `progress` — optional per-event `state` marker frozen in time.
- Deterministic canonicalization: sorted keys, configurable ignore-fields,
  float precision, NFC normalization, whitespace collapsing.
- Strict transcript loader: NaN/Infinity rejection, duplicate-JSON-key
  rejection, oversize-line accounting, honest truncation notes, SHA-256
  input stamping.
- Privacy-preserving evidence: key names and value hashes only; argument
  values are never echoed into reports.
- Verdict contract: `OK` (exit 0) / `WARN` (exit 1) / `LOOP` (exit 2);
  usage errors exit 64, strict parse errors exit 65 — CI can gate directly.
- JSON report mode (`--json`), deterministic byte-identical output.
- Policy system with strict validation (unknown keys are errors) and
  documented bounds on every knob.
- `gyrescope sample` — seeded synthetic transcript generator
  (clean / repeat / cycle / fuzzy) for demos and regression tests.
- Offline enforcement test suite: import allowlist, banned-module and
  banned-call AST scans, socket/DNS sabotage, read-only filesystem guard.
- Full adversarial battery covering malformed input, injection-shaped
  arguments, credential hygiene, resource exhaustion and determinism.
