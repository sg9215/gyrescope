"""Bounded JSONL loading for tool-call transcripts.

The loader is deliberately paranoid because transcripts are untrusted data:

- every line is parsed with ``json.loads`` using a hook that rejects
  NaN/Infinity and duplicate object keys (both are ambiguity hazards);
- over-long lines and unparseable lines are *counted*, never crash the run
  (``--strict`` turns them into a hard error instead);
- input size, event count and line length are capped by policy limits, and
  truncation is reported honestly in the output;
- the raw byte stream is hashed (SHA-256) so reports can be correlated to
  an exact transcript.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
from dataclasses import dataclass, field

from .policy import Policy


class TranscriptTooLarge(Exception):
    """The transcript exceeds limits.max_bytes."""


@dataclass
class LoadedEvent:
    index: int          # 0-based index among parsed events
    line_no: int        # 1-based line number in the file
    tool: str
    args: object
    state: object       # raw progress-field value or None
    extra: dict = field(default_factory=dict)


@dataclass
class LoadStats:
    total_lines: int = 0
    parsed: int = 0
    malformed: int = 0
    malformed_reasons: dict = field(default_factory=dict)
    oversize_lines: int = 0
    truncated: bool = False
    bytes_read: int = 0
    sha256: str = ""


def _reject_constant(name):  # noqa: ANN001 - json hook signature
    raise ValueError("JSON constant %r is not allowed" % name)


def _no_duplicate_keys(pairs):  # noqa: ANN001 - json hook signature
    seen = {}
    for key, val in pairs:
        if key in seen:
            raise ValueError("duplicate object key %r" % key)
        seen[key] = val
    return seen


def _strict_loads(text: str):
    return json.loads(text, parse_constant=_reject_constant,
                      object_pairs_hook=_no_duplicate_keys)


def read_transcript(source, policy: Policy, strict: bool = False):
    """Read a transcript from a path, ``-`` for stdin, or a binary file object.

    Returns ``(events, stats)``.  In non-strict mode malformed lines are
    skipped and counted; in strict mode the first malformed line raises
    :class:`MalformedTranscript`.
    """
    limits = policy.limits
    aliases = policy.aliases
    tool_keys = aliases["tool"]
    args_keys = aliases["args"]
    state_field = policy.progress["field"]

    if isinstance(source, (str, pathlib.Path)) and str(source) == "-":
        raw = sys.stdin.buffer.read()
        name = "<stdin>"
    elif isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
        name = "<memory>"
    elif hasattr(source, "read"):
        raw = source.read()
        name = "<fileobj>"
    else:
        p = pathlib.Path(source)
        try:
            raw = p.read_bytes()
        except OSError as exc:
            raise OSError("cannot read transcript %s: %s"
                          % (p, exc.strerror or exc))
        name = str(p)

    if len(raw) > limits["max_bytes"]:
        raise TranscriptTooLarge(
            "transcript is %d bytes; limits.max_bytes is %d"
            % (len(raw), limits["max_bytes"]))

    stats = LoadStats(bytes_read=len(raw),
                      sha256=hashlib.sha256(raw).hexdigest())

    # Strip a UTF-8 BOM if present.
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]

    events: list[LoadedEvent] = []
    max_events = limits["max_events"]
    max_line = limits["max_line_bytes"]

    for line_no, raw_line in enumerate(raw.splitlines(), start=1):
        stats.total_lines += 1
        stripped = raw_line.strip()
        if not stripped:
            continue  # blank lines are skipped silently, not malformed
        if len(stripped) > max_line:
            stats.oversize_lines += 1
            if strict:
                raise MalformedTranscript(
                    "line %d exceeds max_line_bytes (%d)"
                    % (line_no, max_line))
            continue
        try:
            text = stripped.decode("utf-8")
            obj = _strict_loads(text)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            stats.malformed += 1
            reason = type(exc).__name__
            stats.malformed_reasons[reason] = \
                stats.malformed_reasons.get(reason, 0) + 1
            if strict:
                raise MalformedTranscript(
                    "line %d is not a valid JSON object: %s"
                    % (line_no, exc)) from exc
            continue
        if not isinstance(obj, dict):
            stats.malformed += 1
            stats.malformed_reasons["not-an-object"] = \
                stats.malformed_reasons.get("not-an-object", 0) + 1
            if strict:
                raise MalformedTranscript(
                    "line %d is a JSON value, not an object" % line_no)
            continue

        tool = None
        for key in tool_keys:
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                tool = val.strip()
                break
        if tool is None:
            stats.malformed += 1
            stats.malformed_reasons["missing-tool"] = \
                stats.malformed_reasons.get("missing-tool", 0) + 1
            if strict:
                raise MalformedTranscript(
                    "line %d has no tool field (tried aliases: %s)"
                    % (line_no, ", ".join(tool_keys)))
            continue

        args = None
        for key in args_keys:
            if key in obj:
                args = obj[key]
                break

        state = obj.get(state_field)
        extra = {k: v for k, v in obj.items()
                 if k not in tool_keys and k not in args_keys}

        events.append(LoadedEvent(index=len(events), line_no=line_no,
                                  tool=tool, args=args, state=state,
                                  extra=extra))
        stats.parsed += 1
        if len(events) >= max_events:
            # Honest truncation: report what was analyzed and how much
            # of the file was left unread.
            remaining = raw.count(b"\n") + 1 - line_no
            stats.truncated = True
            stats.malformed_reasons["truncated-note"] = remaining
            break

    return events, stats


class MalformedTranscript(Exception):
    """Raised in strict mode when a line cannot be parsed."""
