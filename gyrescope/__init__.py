"""gyrescope -- offline loop auditor for AI-agent tool-call transcripts.

Public API:
    analyze(events, policy=None, input_name=...) -> Report
    Policy / PolicyError          -- configuration
    read_transcript(source, ...)  -- bounded JSONL loading
    Report                        -- verdict + evidence

Zero runtime dependencies; Python 3.10+.  The engine performs no network
I/O, spawns no processes and treats every argument value as opaque data.
"""

from __future__ import annotations

from ._version import __version__

from .policy import Policy, PolicyError
from .events import (LoadedEvent, LoadStats, MalformedTranscript,
                     TranscriptTooLarge, read_transcript)
from .normalize import NormalizeConfig, canonical, event_hash, signature
from .detectors import run_detectors
from .report import EXIT_CODES, Report, build_report, render

__version__ = "1.0.0"

__all__ = [
    "analyze", "Policy", "PolicyError", "LoadedEvent", "LoadStats",
    "MalformedTranscript", "TranscriptTooLarge", "read_transcript",
    "NormalizeConfig", "canonical", "event_hash", "signature",
    "run_detectors", "Report", "build_report", "render", "EXIT_CODES",
    "__version__",
]


def analyze(events, policy: Policy | None = None,
            input_name: str = "<memory>", input_sha256: str | None = None,
            input_bytes: int | None = None, strict: bool = False) -> Report:
    """Analyze a list of already-parsed event dicts.

    Each event dict must carry a tool name under one of the policy's tool
    aliases (default: ``tool``, ``name``, ``tool_name``); everything else is
    treated as arguments/state.  This is the library entry point used by
    tests and embedders; the CLI composes read_transcript() + analyze().
    """
    if policy is None:
        policy = Policy()
    from .events import LoadStats, read_transcript as _read

    # Reuse the loader for validation/normalization by re-serializing the
    # provided events to JSONL -- deterministic and keeps one code path.
    import json as _json
    lines = []
    for ev in events:
        if not isinstance(ev, dict):
            raise TypeError("analyze() expects dicts, got %r" % type(ev))
        lines.append(_json.dumps(ev, ensure_ascii=False, default=str))
    payload = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    parsed, stats = _read(payload, policy, strict=strict)
    if input_sha256 is None:
        import hashlib as _hashlib
        input_sha256 = _hashlib.sha256(payload).hexdigest()
    if input_bytes is None:
        input_bytes = len(payload)

    cfg = NormalizeConfig(
        ignore_fields=policy.normalize["ignore_fields"],
        float_precision=policy.normalize["float_precision"],
        max_depth=policy.normalize["max_depth"],
    )
    hits, warns, notes = run_detectors(parsed, cfg, policy)
    stats.bytes_read = input_bytes
    stats.sha256 = input_sha256
    return build_report(parsed, stats, hits, warns, notes, policy,
                        input_name=input_name, policy_source=policy.source)
