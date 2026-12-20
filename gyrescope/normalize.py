"""Canonicalization and signature hashing for tool-call events.

A *signature* is the stable identity of one tool call: the tool name plus a
canonicalized form of its arguments. Two calls share a signature when a
reasonable observer would say "the agent just did the same thing again".

Canonicalization deliberately absorbs the noise that agents inject by
accident (re-sorted JSON keys, float jitter, whitespace, Unicode
normalization forms) while keeping everything else intact.  Which fields are
dropped is configurable through the policy (``normalize.ignore_fields``).

Security notes:
- arguments are opaque DATA here; they are never executed or interpreted;
- canonical forms are pure functions of the parsed JSON, so signatures are
  deterministic across runs and platforms;
- hashing uses SHA-256 truncated to 16 hex chars -- enough to correlate,
  not enough to recover content.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata

# Fields that vary per attempt without changing what the agent is doing.
DEFAULT_IGNORE_FIELDS = (
    "ts", "timestamp", "time", "t",
    "call_id", "id", "request_id", "trace_id", "span_id", "uuid",
    "duration_ms", "elapsed_ms", "latency_ms", "attempt", "seq",
)

MAX_DEPTH_DEFAULT = 64


class NormalizeError(ValueError):
    """Raised when an event cannot be canonicalized (too deep, wrong types)."""


class NormalizeConfig:
    """Immutable-ish configuration for :func:`canonical` and signatures."""

    __slots__ = ("ignore_fields", "float_precision", "max_depth")

    def __init__(self, ignore_fields=None, float_precision: int = 6,
                 max_depth: int = MAX_DEPTH_DEFAULT) -> None:
        self.ignore_fields = frozenset(
            DEFAULT_IGNORE_FIELDS if ignore_fields is None else ignore_fields
        )
        self.float_precision = float_precision
        self.max_depth = max_depth

    def summary(self) -> dict:
        return {
            "ignore_fields": sorted(self.ignore_fields),
            "float_precision": self.float_precision,
            "max_depth": self.max_depth,
        }


def canonical(value, cfg: NormalizeConfig, depth: int = 0):
    """Return a canonical, hashable-friendly form of ``value``.

    - dict keys are sorted (non-string keys are coerced with ``str()``),
      configured ignore-fields are dropped;
    - lists keep their order (argument order can be semantically relevant);
    - floats are rounded to ``cfg.float_precision`` digits; whole floats
      collapse to ints;
    - strings are NFC-normalized and internal whitespace runs collapse;
    - bools, ints and None pass through unchanged.
    """
    if depth > cfg.max_depth:
        raise NormalizeError("nesting deeper than max_depth=%d" % cfg.max_depth)
    if isinstance(value, dict):
        out = {}
        for key in sorted(value.keys(), key=str):
            k = key if isinstance(key, str) else str(key)
            if k in cfg.ignore_fields:
                continue
            out[k] = canonical(value[key], cfg, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [canonical(v, cfg, depth + 1) for v in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            # NaN/Infinity are rejected at parse time; a programmatic caller
            # can still pass them -- normalize them to a stable string.
            return "nan" if value != value else ("inf" if value > 0 else "-inf")
        r = round(value, cfg.float_precision)
        if r == int(r) and abs(r) < 1e15:
            return int(r)
        return r
    if isinstance(value, str):
        s = unicodedata.normalize("NFC", value)
        return " ".join(s.split())
    # Any exotic programmatic input is stringified deterministically.
    return str(value)


def signature(tool: str, args, cfg: NormalizeConfig) -> str:
    """Build the full signature string for one tool call."""
    canon = canonical(args, cfg)
    body = json.dumps(canon, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))
    return tool + "\x1f" + body


def event_hash(sig: str) -> str:
    """Stable 16-hex-char hash of a signature string."""
    return hashlib.sha256(sig.encode("utf-8")).hexdigest()[:16]


def value_hash(value) -> str:
    """Stable 12-hex-char hash of any canonicalized value.

    Used for privacy-preserving evidence: the report shows value hashes,
    never raw argument values.
    """
    body = json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:12]
