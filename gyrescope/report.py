"""Report assembly and rendering: verdicts, evidence, JSON and text output.

Honesty rules enforced here:
- the verdict is derived mechanically from detector hits and warns;
- truncation and skipped lines are surfaced, never hidden;
- evidence previews show key names and value hashes, never raw argument
  values, so the report cannot amplify secrets it was shown;
- the JSON output is deterministic (sorted keys) for the same input.
"""

from __future__ import annotations

import json
import sys

from ._version import __version__

EXIT_CODES = {"OK": 0, "WARN": 1, "LOOP": 2}
VERDICT_EXPLAIN = {
    "OK": "no loop signal above policy thresholds",
    "WARN": "elevated repetition, below loop thresholds",
    "LOOP": "a detector found strong loop evidence",
}


class Report:
    """Assembled analysis result (plain serializable dict at the core)."""

    def __init__(self, data: dict) -> None:
        self.data = data

    @property
    def verdict(self) -> str:
        return self.data["verdict"]

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict]

    def to_json(self) -> str:
        return json.dumps(self.data, sort_keys=True, ensure_ascii=False,
                          indent=2)

    def to_text(self) -> str:
        d = self.data
        lines = []
        lines.append("gyrescope %s -- agent loop auditor" % __version__)
        lines.append("input     : %s" % d["input"]["name"])
        lines.append("sha256    : %s" % d["input"]["sha256"])
        lines.append("events    : %d parsed, %d unique signatures"
                     % (d["stats"]["events"], d["stats"]["unique_signatures"]))
        if d["stats"]["malformed_lines"]:
            lines.append("malformed : %d line(s) skipped (%s)"
                         % (d["stats"]["malformed_lines"],
                            ", ".join("%s x%d" % (k, v) for k, v in
                                      sorted(d["stats"]["malformed_reasons"].items())
                                      if k != "truncated-note")))
        if d["stats"]["oversize_lines"]:
            lines.append("oversize  : %d line(s) over max_line_bytes"
                         % d["stats"]["oversize_lines"])
        if d["stats"]["truncated"]:
            lines.append("truncated : %s"
                         % d["stats"].get("truncation_note",
                                          "input truncated at limits.max_events"))
        tools = d["stats"]["tools"]
        top = ", ".join("%s x%d" % (t, c) for t, c in tools[:6])
        lines.append("tools     : %s" % (top if tools else "(none)"))
        lines.append("")
        verdict_line = "VERDICT: %s (%s)" % (d["verdict"], VERDICT_EXPLAIN[d["verdict"]])
        lines.append(verdict_line)
        for hit in d["hits"]:
            lines.append("")
            lines.append("  LOOP EVIDENCE [%s]" % hit["detector"])
            for key, val in hit.items():
                if key in ("detector", "level"):
                    continue
                lines.append("    %s: %s" % (key, _short(val)))
        for warn in d["warns"]:
            lines.append("")
            lines.append("  warning [%s] %s"
                         % (warn["detector"], _short(warn)))
        for note in d["notes"]:
            lines.append("  note: %s" % note)
        lines.append("")
        lines.append("exit code %d -- 0=OK 1=WARN 2=LOOP (see: gyrescope explain)"
                     % d["exit_code"])
        return "\n".join(lines)


def _short(value, limit: int = 160) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "...(%d chars)" % len(text)


def build_report(events, stats, hits, warns, notes, policy,
                 input_name, policy_source) -> Report:
    """Assemble the final report dict from engine outputs."""
    from .normalize import NormalizeConfig, signature, event_hash

    cfg = NormalizeConfig(
        ignore_fields=policy.normalize["ignore_fields"],
        float_precision=policy.normalize["float_precision"],
        max_depth=policy.normalize["max_depth"],
    )

    sigs = {event_hash(signature(ev.tool, ev.args, cfg)) for ev in events}
    tool_counts: dict = {}
    for ev in events:
        tool_counts[ev.tool] = tool_counts.get(ev.tool, 0) + 1
    tools_sorted = sorted(tool_counts.items(), key=lambda kv: (-kv[1], kv[0]))

    for hit in hits:
        hit["level"] = "loop"
    for warn in warns:
        warn["level"] = "warn"

    verdict = "LOOP" if hits else ("WARN" if warns else "OK")

    truncation_note = None
    if stats.truncated:
        remaining = stats.malformed_reasons.get("truncated-note")
        truncation_note = (
            "analyzed first %d events; roughly %d more line(s) were not read "
            "-- raise limits.max_events to analyze the full transcript"
            % (stats.parsed, max(0, remaining or 0)))

    reasons = {k: v for k, v in stats.malformed_reasons.items()
               if k != "truncated-note"}

    data = {
        "tool": "gyrescope",
        "version": __version__,
        "input": {
            "name": input_name,
            "sha256": stats.sha256,
            "bytes": stats.bytes_read,
        },
        "verdict": verdict,
        "exit_code": EXIT_CODES[verdict],
        "stats": {
            "events": stats.parsed,
            "total_lines": stats.total_lines,
            "unique_signatures": len(sigs),
            "tools": tools_sorted,
            "malformed_lines": stats.malformed,
            "malformed_reasons": reasons,
            "oversize_lines": stats.oversize_lines,
            "truncated": stats.truncated,
        },
        "hits": hits,
        "warns": warns,
        "notes": notes,
        "policy": {
            "source": policy_source,
            "effective": policy.summary(),
        },
    }
    if truncation_note:
        data["stats"]["truncation_note"] = truncation_note
    return Report(data)


def render(report: Report, as_json: bool, stream=None) -> None:
    if stream is None:
        stream = sys.stdout  # resolve at call time (import-time binding
    if as_json:              # would break capture/testing harnesses)
        stream.write(report.to_json() + "\n")
    else:
        stream.write(report.to_text() + "\n")
