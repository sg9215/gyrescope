# Design notes

Decisions made while building gyrescope, kept short and honest.

## Why signatures, not raw events

A "loop" is a judgment about *intent-shaped repetition*: the same logical
action happening again. Raw events differ cosmetically (re-sorted keys,
float jitter, fresh timestamps, new call ids) while being the same action.
The engine therefore hashes a canonicalized signature — tool name plus
canonical arguments — and all detectors work on that hash sequence.
Canonicalization is deterministic and documented; `ignore_fields` carries
the per-attempt noise (ts, call_id, attempt, ...).

Trade-off: two genuinely-different calls whose arguments differ only in
ignored fields collapse to one signature. That is the intended semantic:
if only the timestamp changed, the agent is repeating itself.

## Why four detectors

No single detector catches every loop shape:

- **repeat** catches "hammer the same call" (period-1, scattered);
- **cycle** catches "rotate through k calls forever" (strict tail
  periodicity — cheap, exact, and immune to one-off interruptions before
  the tail);
- **fuzzy** catches "same call with a slightly different query" — the
  pattern practitioners describe most often (an LLM rephrasing a failing
  query). Token Jaccard is used instead of edit distance because it is
  O(len) per pair with native set operations, which keeps the detector
  bounded against adversarially long arguments;
- **progress** uses an optional per-event state marker to catch "inputs
  vary but the world never changes" — the strongest loop signal when
  exporters provide it.

## Boundedness is a security property

Every detector is O(n · window) or better; the fuzzy detector adds a
comparison budget, candidate caps and signature caps. Input size, event
count and line length are capped with honest truncation notes. A hostile
transcript can waste the caps' worth of work — and no more — and the
report always says what was skipped. This is why the engine can be pointed
at untrusted logs.

## Why exit codes are the contract

The primary consumer is automation (CI jobs, run wrappers, cron audits).
`OK/WARN/LOOP` map to `0/1/2` so gating is one shell line. argparse's
default usage-error exit code is 2 — which would collide with LOOP — so
usage errors exit 64 and strict parse errors exit 65. `gyrescope explain`
prints the contract.

## Privacy posture

- **Value hashing in evidence.** Transcripts can contain secrets (agents
  routinely pass tokens as arguments). The report therefore shows key
  names and 12-hex value hashes only — enough to correlate repeats, not
  enough to leak. A loop auditor that echoed arguments would itself
  become a data-leak surface.

## Determinism

Reports are byte-identical for identical input: sorted keys everywhere,
no timestamps in output, seeded generators, stable ordering of evidence.
This makes reports diffable and cacheable, and makes the CI contract
testable.

## Honest limitations

- Exact periodicity means interleaved noise breaks `cycle` detection —
  deliberate (cheap + precise); `repeat` and `fuzzy` cover the rest.
- `max_period` default 8; a period-12 loop is invisible to `cycle`
  (configurable) — and invisible loops are still visible to `repeat`
  whenever a signature recurs.
- The fuzzy token model is set-based: token *order* inside an argument
  string is not compared.
- The optional progress detector is inert unless the exporter emits the
  state field; "auto" mode requires ≥80% coverage before it judges.
