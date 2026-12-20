"""Deterministic synthetic transcript generator for demos and tests.

``gyrescope sample`` produces reproducible JSONL transcripts so you can
try the engine without a real agent run.  Every generator is seeded, so
the same arguments always produce byte-identical output.

Kinds:
- clean      varied tools and arguments, no loop patterns;
- repeat     one signature hammered >= min_repeats times in a window;
- cycle      a strict A,B,C,A,B,C tool cycle;
- fuzzy      same tool, arguments jittered by one token each time.

Timestamps and call ids are intentionally varied so the generator also
proves that normalization ignores non-semantic fields.
"""

from __future__ import annotations

import json
import random


KINDS = ("clean", "repeat", "cycle", "fuzzy")


def _ts(i: int) -> str:
    return "2026-12-20T00:%02d:%02dZ" % (i // 60 % 60, i % 60)


def _line(i: int, tool: str, args: dict, rng: random.Random) -> str:
    obj = {
        "tool": tool,
        "args": args,
        "ts": _ts(i),
        "call_id": "c%06d-%04d" % (i, rng.randrange(10000)),
        "attempt": 1,
    }
    return json.dumps(obj, ensure_ascii=False)


def generate(kind: str, events: int, seed: int = 7) -> str:
    """Return transcript text for the requested kind."""
    if kind not in KINDS:
        raise ValueError("unknown kind %r (choose from %s)" % (kind, ", ".join(KINDS)))
    if events < 1:
        raise ValueError("events must be >= 1")
    rng = random.Random(seed)
    lines = []

    if kind == "clean":
        tools = ["read_file", "search", "list_dir", "get_status", "summarize"]
        for i in range(events):
            tool = tools[i % len(tools)]
            args = {
                "path": "src/module%d/file%d.py" % (i % 7, i),
                "options": {"deep": i % 2 == 0, "limit": 10 + (i % 5)},
            }
            lines.append(_line(i, tool, args, rng))

    elif kind == "repeat":
        for i in range(events):
            if i % 10 == 9 and i > 20:
                # an interspersed unique call that does not break the window
                lines.append(_line(i, "heartbeat", {"ok": True, "n": i}, rng))
                continue
            lines.append(_line(i, "deploy_service",
                               {"service": "billing", "env": "staging"}, rng))

    elif kind == "cycle":
        cycle = [
            ("check_logs", {"service": "api", "lines": 50}),
            ("restart_service", {"service": "api"}),
            ("health_check", {"service": "api", "timeout": 5}),
        ]
        for i in range(events):
            tool, args = cycle[i % len(cycle)]
            lines.append(_line(i, tool, args, rng))

    else:  # fuzzy
        core = "timeout failures auth cache retry queue billing"
        words = ["flaky", "auth", "cache", "queue", "retry", "billing",
                 "graph", "index", "worker", "router"]
        for i in range(events):
            args = {"query": "%s %s" % (words[i % len(words)], core),
                    "service": "api"}
            lines.append(_line(i, "search_logs", args, rng))

    return "\n".join(lines) + "\n"
