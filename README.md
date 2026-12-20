<p align="center"><img src="assets/banner.png" alt="GyreScope banner" width="880"></p>

# GyreScope

**Catch the loops your agent is stuck in — offline, from the transcript, with evidence.**

A gyre is a system of circulating currents: constant motion, zero progress.
When an LLM agent calls the same tool ten times with a slightly different
query, or rotates through `check → restart → health_check → check` forever,
it is stuck in a gyre — quietly burning tokens, wall-clock time and money.
GyreScope audits a saved tool-call transcript and returns a verdict:
`OK`, `WARN`, or `LOOP`, with the exact evidence — period, span, and the
signatures involved — instead of a hunch.

It is a zero-dependency Python CLI: point it at any JSONL transcript (or
stdin), read the report, gate your CI on the exit code. No framework
integration, no instrumentation, no network.

<p>
<a href="https://github.com/sg9215/gyrescope/actions/workflows/ci.yml"><img src="https://github.com/sg9215/gyrescope/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/sg9215/gyrescope/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
<img src="https://img.shields.io/badge/Python-3.10%2B-blue" alt="Python 3.10+">
<img src="https://img.shields.io/badge/dependencies-0-4c1" alt="Dependencies: 0">
<img src="https://img.shields.io/badge/tests-242%20passing-4c1" alt="Tests: 242 passing">
</p>

## The problem

Agent loops are one of the most commonly reported failure modes of
tool-using LLM agents, and the standard defenses are crude:

- `max_iterations` / recursion caps treat the symptom: they stop the run
  after N steps — long after the loop started — and misfire on legitimately
  long tasks ([futureagi.com](https://futureagi.com/blog/loop-engineering/ai-agent-stuck-in-loop),
  [nihardaily.com](https://nihardaily.com/posts/your-agent-loops-forever-it-is-probably-toolchoice));
- framework watchers (e.g. [pi-antiloop](https://pi.dev/packages/pi-antiloop))
  must be embedded in one specific agent runtime;
- observability platforms show trajectories but require instrumentation and
  an external service ([truefoundry.com](https://www.truefoundry.com/blog/ai-agent-observability)).

The missing piece is boring and useful: a standalone, offline auditor that
takes a transcript you already have (agents log their calls; the logs are
just JSONL) and answers, with evidence, "did this run loop?" Loop patterns
are also a security concern — adversarial prompt injection can deliberately
drive agents into loops (termination-poisoning, arXiv:2605.05846), making
post-hoc detection part of a defense-in-depth posture.

## What it detects

Four bounded detectors run over the sequence of call signatures (tool name
+ canonicalized arguments):

| Detector | Pattern | Example |
|---|---|---|
| `repeat` | same signature hammered inside a sliding window | `deploy(billing, staging)` × 3+ |
| `cycle` | periodic run anywhere in the window: A,B,A,B,... | `check → restart → health_check → check → ...` |
| `fuzzy` | same tool, distinct-but-near-duplicate args (token Jaccard) | same search reworded ten times |
| `progress` | optional per-event `state` marker frozen in time | calls continue, world never changes |

Canonicalization absorbs the noise agents inject by accident: re-sorted
keys, float jitter, whitespace, Unicode forms, timestamps and call ids
(configurable `ignore_fields`). What remains is the logical action.

## Usage

```bash
pip install gyrescope            # or: pip install . from a checkout

# audit a transcript (human report, verdict on the last line)
gyrescope check transcript.jsonl

# machine report
gyrescope check transcript.jsonl --json

# stdin works too
agent-run --log - | gyrescope check -

# try it without a transcript: generate a deterministic stuck agent
gyrescope sample --kind cycle --events 60 | gyrescope check -
```

Every command line above is exercised in CI.

### The exit-code contract

| Verdict | Exit | Meaning |
|---|---|---|
| `OK` | 0 | no loop signal above policy thresholds |
| `WARN` | 1 | elevated repetition, below loop thresholds |
| `LOOP` | 2 | a detector found strong loop evidence |
| usage/config error | 64 | missing file, invalid policy, bad arguments |
| strict parse error | 65 | `--strict` and the transcript is malformed |

Gate a pipeline in one line:

```bash
gyrescope check run.jsonl --json > report.json   # exit 2 fails the job
```

## How it works

1. **Load** — bounded JSONL parsing: NaN/Infinity and duplicate JSON keys
   are rejected, over-long lines are counted, malformed lines are skipped
   and reported, and the input is SHA-256-stamped. Truncation at
   `limits.max_events` is stated in the report, never hidden.
2. **Canonicalize** — arguments become a deterministic canonical form:
   sorted keys, NFC normalization, whitespace collapsing, float rounding,
   ignored per-attempt fields dropped. The signature is `tool + canonical
   args`, hashed with SHA-256 (16 hex chars).
3. **Detect** — the four detectors run over the hash sequence. Every
   detector is bounded by windows, candidate caps and comparison budgets;
   a hostile transcript can cost you the caps, and no more.
4. **Report** — verdict, evidence with absolute indices and previews,
   stats, notes, and the effective policy. Byte-identical output for
   identical input (determinism is a feature, and a test).

## Privacy model

Transcripts routinely contain secrets — agents pass tokens as arguments.
GyreScope's reports show **key names and value hashes, never values**:
enough to correlate repeats (`password=3f2a9b…` appears in every repeated
call), not enough to leak. The engine treats every argument as opaque data:
injection strings, URLs and file paths are hashed, never executed, fetched,
followed, or written out. See [SECURITY.md](SECURITY.md) for the full
data-handling model and its honest limits.

## Configuration

Defaults work out of the box. For tuning, pass a policy JSON — unknown keys
are errors, so a typo can never silently disable a detector:

```bash
gyrescope check transcript.jsonl --policy examples/policy.json
```

```json
{
  "repeat":   {"min_repeats": 3, "window": 50},
  "cycle":    {"max_period": 8, "min_cycles": 2, "window": 200},
  "fuzzy":    {"min_similarity": 0.80, "min_pairs": 3},
  "progress": {"field": "state", "enabled": "auto"},
  "limits":   {"max_bytes": 52428800, "max_events": 100000}
}
```

Every knob, its bounds and its default are documented in
[`examples/policy.json`](examples/policy.json); design rationale lives in
[`references/design-notes.md`](references/design-notes.md).

## Example report

Real output for the bundled example (`examples/loop.jsonl`, a planted
period-3 cycle):

```
$ gyrescope check examples/loop.jsonl
gyrescope 1.0.0 -- agent loop auditor
input     : examples/loop.jsonl
sha256    : 49bf9c62300ecce8af0ca1af18cf175f66279f379de5bbf0a7a85a552ec84556
events    : 60 parsed, 3 unique signatures
tools     : check_logs x20, health_check x20, restart_service x20

VERDICT: LOOP (a detector found strong loop evidence)

  LOOP EVIDENCE [repeat]
    signature_hash: "6718dc6da9b884fd"
    count: 3
    window: 50
    indices: [0, 3, 6]
    preview: "check_logs(lines=1a6562590ef1, service=63e3a42fcd0c)"

  LOOP EVIDENCE [repeat]
    signature_hash: "9e76e1ccf9a5a76c"
    count: 3
    window: 50
    indices: [1, 4, 7]
    preview: "restart_service(service=63e3a42fcd0c)"

  LOOP EVIDENCE [repeat]
    signature_hash: "0b54cfc96035f3c6"
    count: 3
    window: 50
    indices: [2, 5, 8]
    preview: "health_check(service=63e3a42fcd0c, timeout=ef2d127de37b)"

  LOOP EVIDENCE [cycle]
    period: 3
    cycles: 20
    span: [0, 59]
    sequence: ["6718dc6da9b884fd", "9e76e1ccf9a5a76c", "0b54cfc96035f3c6"]
    previews: ["check_logs(lines=1a6562590ef1, service=63e3a42fcd0c)", "restart_service(service=63e3a42fcd0c)", "health_check(service=63e3a42fcd0c, timeout=ef2d127de37b)"]

exit code 2 -- 0=OK 1=WARN 2=LOOP (see: gyrescope explain)
```

## Security model

- **Offline by construction, enforced by tests.** The test suite scans the
  shipped source with an AST allowlist (stdlib-only imports), bans network,
  subprocess, pickle and dynamic-execution imports outright, and runs the
  engine with `socket`, `create_connection` and `getaddrinfo` sabotaged.
- **Read-only.** The engine never writes; `sample -o` is the only write
  path and refuses to clobber without `--force`.
- **Bounded everywhere.** Input bytes, event count, line length, detector
  windows, fuzzy comparison budget — all capped, all reported when hit.
- **No trust in input.** Malformed, hostile, or absurd transcripts produce
  verdicts or counted skips — never crashes, never silent success.

These are regression guards, not formal proofs; see SECURITY.md for what
is *not* guaranteed.

## Installation

```bash
pip install .                    # from a checkout
# or for development:
pip install -e .
pip install -r requirements-dev.txt
pytest -q                        # 242 tests
python demo/run_demo.py          # end-to-end selfcheck
```

Python 3.10+ (tested on 3.10 and 3.12 in CI). No compilation, no runtime
dependencies.

## Known limitations

- `cycle` detects periods up to `max_period` (default 8); a period-12 loop
  is invisible to it (raise the knob) — though `repeat` still sees any
  recurring signature.
- `fuzzy` compares bounded-length signatures under a comparison budget;
  exhaustion is reported as a note, not hidden.
- Transcripts that are not JSONL (e.g. raw text logs) need conversion.
- One post-hoc auditor cannot prevent loops in-flight; pair it with your
  harness's step caps. Detection and prevention are different tools.

## What makes it different

- **Standalone**: works on saved transcripts from any agent framework,
  today, with zero integration.
- **Zero dependencies**: the entire engine is Python stdlib, enforced by
  an import allowlist in the test suite.
- **Evidence over vibes**: every verdict ships the indices, spans and
  signature hashes that justify it.
- **A contract, not a dashboard**: exit codes your CI can gate on,
  deterministic reports your tests can assert on.

## License

[MIT](LICENSE) — © 2026 Subhasish Giri

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: zero runtime
dependencies, offline forever, deterministic outputs, tests for every
behavior change — including the adversarial kind.
