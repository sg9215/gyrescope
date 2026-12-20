---
name: gyrescope
version: 1.0.0
description: Audit an AI agent's tool-call transcript for stuck loops before they burn token budget. Use when an agent run "went on forever", repeated the same calls, spun between a few tools, or when you want a bounded, offline verdict (OK/WARN/LOOP) on any saved JSONL of tool calls. Zero dependencies, evidence-cited, CI-gating exit codes.
license: MIT
---

# GyreScope — agent loop auditor

## When to use this skill

- An agent run finished suspiciously late or expensive, and you have its
  saved tool-call log (JSONL: one JSON object per call).
- You are about to retry a run and want to know whether the last one was
  actually stuck in a loop.
- You are wiring an automated gate: fail the job when a run loops.
- You want to compare "is this agent family loop-prone?" across saved runs.

Do **not** use it as a live runtime guard inside another process — it is a
post-hoc auditor for saved transcripts. It never touches the network.

## Workflow

1. **Collect the transcript.** One JSON object per line, at minimum a tool
   name (`tool`, `name`, or `tool_name`) and optionally its arguments
   (`args`, `arguments`, `parameters`, `input`). Timestamps and call ids
   are fine — they are ignored during comparison. Agents can save their
   own logs; any JSONL of tool calls works.
2. **Run the audit.**
   ```bash
   gyrescope check transcript.jsonl            # human report
   gyrescope check transcript.jsonl --json     # machine report
   gyrescope check - < transcript.jsonl        # stdin
   ```
3. **Read the verdict.**
   - `LOOP` (exit 2): a detector found strong evidence — read the LOOP
     EVIDENCE block; `cycle` shows the period and repeated sequence,
     `repeat` shows the hammered signature, `fuzzy` shows near-duplicates
     (the "same call with slightly different query" pattern), `progress`
     means a state marker stopped changing while calls continued.
   - `WARN` (exit 1): elevated repetition below thresholds — worth a look,
     not a failure.
   - `OK` (exit 0): no signal above thresholds.
4. **Tune if needed.** Copy `examples/policy.json`, adjust thresholds
   (`repeat.min_repeats`, `cycle.max_period`, `fuzzy.min_similarity`, ...),
   re-run with `--policy`. Unknown policy keys are errors by design.
5. **Automate.** Exit codes are a contract: 0/1/2 = OK/WARN/LOOP, 64 =
   usage/config error, 65 = strict parse error. In CI, a LOOP verdict
   fails the job with no extra scripting.

## Interpreting honestly

- The engine reports exactly what it analyzed; if the input was truncated
  at `limits.max_events` the report says so — do not present a truncated
  audit as complete.
- Malformed lines are counted, not hidden. A high `malformed` count means
  the transcript format does not match the schema; fix the exporter.
- `WARN` is not `LOOP`. Present warnings as warnings.
- Evidence previews show key names and value hashes — never argument
  values. Do not claim the report "shows the leaked payload"; it shows
  structure, deliberately.

## Safety properties

- Offline and read-only: no network, no subprocesses, no filesystem
  writes (enforced by the test suite, not just documented).
- Bounded: windows, comparison budgets and input caps mean a hostile
  transcript cannot make the engine hang or explode.
- Arguments are opaque data: injection strings inside tool arguments are
  canonicalized and hashed like any other bytes and can never steer the
  engine.

## Files

- `examples/loop.jsonl`, `examples/clean.jsonl` — ready-made demo inputs.
- `examples/policy.json` — annotated starter policy.
- `README.md` — full detector reference, security model, limitations.
- `SECURITY.md` — data-handling model and honest known limitations.
