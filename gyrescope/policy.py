"""Policy loading, validation and defaults.

A policy is a JSON document.  Validation is strict: unknown keys and wrong
types are errors, not warnings -- a silently ignored typo would look like a
detector that never fires.  Every knob has a documented default so an empty
``{}`` policy is valid and means "all defaults".

Security notes:
- no schema libraries, no eval, no dynamic imports -- plain dict walking;
- bounds on every numeric knob keep the detectors bounded even if a
  hand-edited policy sets them to silly values.
"""

from __future__ import annotations

import json
import pathlib

DEFAULT_TOOL_ALIASES = ["tool", "name", "tool_name"]
DEFAULT_ARGS_ALIASES = ["args", "arguments", "parameters", "input"]


class PolicyError(ValueError):
    """Raised for unreadable, invalid or out-of-bounds policies."""


DEFAULTS = {
    "repeat": {"min_repeats": 3, "window": 50},
    "cycle": {"max_period": 8, "min_cycles": 2, "window": 200},
    "fuzzy": {
        "min_similarity": 0.80,
        "window": 20,
        "min_pairs": 3,
        "candidates": 8,
        "budget": 2000,
        "max_sig_chars": 300,
    },
    "progress": {"field": "state", "min_repeats": 4, "window": 50,
                 "enabled": "auto"},
    "normalize": {"ignore_fields": None, "float_precision": 6,
                  "max_depth": 64},
    "aliases": {"tool": DEFAULT_TOOL_ALIASES, "args": DEFAULT_ARGS_ALIASES},
    "limits": {"max_bytes": 52428800, "max_events": 100000,
               "max_line_bytes": 1048576},
    "warn_ratio": 0.8,
}

_BOUNDS = {
    "repeat.min_repeats": (2, 1000),
    "repeat.window": (5, 100000),
    "cycle.max_period": (1, 64),
    "cycle.min_cycles": (2, 1000),
    "cycle.window": (10, 100000),
    "fuzzy.min_similarity": (0.0, 1.0),
    "fuzzy.window": (1, 10000),
    "fuzzy.min_pairs": (2, 10000),
    "fuzzy.candidates": (2, 100),
    "fuzzy.budget": (100, 1000000),
    "fuzzy.max_sig_chars": (32, 4096),
    "progress.min_repeats": (2, 1000),
    "progress.window": (5, 100000),
    "normalize.float_precision": (0, 12),
    "normalize.max_depth": (4, 512),
    "limits.max_bytes": (1024, 1073741824),
    "limits.max_events": (1, 10000000),
    "limits.max_line_bytes": (256, 104857600),
    "warn_ratio": (0.5, 1.0),
}

_SECTIONS = {k: list(v.keys()) for k, v in DEFAULTS.items() if isinstance(v, dict)}
_SECTIONS["aliases"] = ["tool", "args"]


class Policy:
    """Validated, immutable policy object."""

    __slots__ = ("repeat", "cycle", "fuzzy", "progress", "normalize",
                 "aliases", "limits", "warn_ratio", "source")

    def __init__(self, source: str = "defaults") -> None:
        self.repeat = dict(DEFAULTS["repeat"])
        self.cycle = dict(DEFAULTS["cycle"])
        self.fuzzy = dict(DEFAULTS["fuzzy"])
        self.progress = dict(DEFAULTS["progress"])
        self.normalize = dict(DEFAULTS["normalize"])
        self.aliases = {k: list(v) for k, v in DEFAULTS["aliases"].items()}
        self.limits = dict(DEFAULTS["limits"])
        self.warn_ratio = DEFAULTS["warn_ratio"]
        self.source = source

    def summary(self) -> dict:
        flat = {}
        for section in ("repeat", "cycle", "fuzzy", "progress", "normalize",
                        "aliases", "limits"):
            for key, val in getattr(self, section).items():
                flat["%s.%s" % (section, key)] = val
        flat["warn_ratio"] = self.warn_ratio
        return flat


def _check_bounds(path: str, value) -> None:
    lo, hi = _BOUNDS[path]
    if not lo <= value <= hi:
        raise PolicyError("%s = %r out of bounds [%s, %s]" % (path, value, lo, hi))


def _validate_int(path: str, value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError("%s must be an int, got %r" % (path, value))
    _check_bounds(path, value)
    return value


def _validate_float(path: str, value) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError("%s must be a number, got %r" % (path, value))
    value = float(value)
    _check_bounds(path, value)
    return value


def _validate_str_list(path: str, value) -> list:
    if not isinstance(value, list) or not value:
        raise PolicyError("%s must be a non-empty list of strings" % path)
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise PolicyError("%s must contain non-empty strings, got %r"
                              % (path, item))
    return list(value)


def _apply(policy: Policy, data: dict) -> None:
    if not isinstance(data, dict):
        raise PolicyError("policy root must be a JSON object")
    for key in data:
        if key not in DEFAULTS:
            raise PolicyError("unknown policy key: %r (known: %s)"
                              % (key, ", ".join(sorted(DEFAULTS))))
    for section, values in data.items():
        if section == "warn_ratio":
            policy.warn_ratio = _validate_float("warn_ratio", values)
            continue
        if not isinstance(values, dict):
            raise PolicyError("policy section %r must be an object" % section)
        known = _SECTIONS[section]
        for key, val in values.items():
            if key not in known:
                raise PolicyError("unknown key %r in section %r (known: %s)"
                                  % (key, section, ", ".join(known)))
            path = "%s.%s" % (section, key)
            target = getattr(policy, section)
            if path in ("repeat.min_repeats", "repeat.window",
                        "cycle.max_period", "cycle.min_cycles",
                        "cycle.window", "fuzzy.window", "fuzzy.min_pairs",
                        "fuzzy.candidates", "fuzzy.budget",
                        "fuzzy.max_sig_chars", "progress.min_repeats",
                        "progress.window", "normalize.float_precision",
                        "normalize.max_depth", "limits.max_bytes",
                        "limits.max_events", "limits.max_line_bytes"):
                target[key] = _validate_int(path, val)
            elif path == "fuzzy.min_similarity" or path == "warn_ratio":
                target[key] = _validate_float(path, val)
            elif path == "progress.enabled":
                if val not in ("auto", "on", "off"):
                    raise PolicyError("progress.enabled must be 'auto', 'on' "
                                      "or 'off', got %r" % (val,))
                target[key] = val
            elif path == "progress.field":
                if not isinstance(val, str) or not val.strip():
                    raise PolicyError("progress.field must be a non-empty "
                                      "string")
                target[key] = val
            elif path == "normalize.ignore_fields":
                if val is None:
                    target[key] = None  # keep engine default list
                elif isinstance(val, list):
                    for item in val:
                        if not isinstance(item, str) or not item:
                            raise PolicyError(
                                "normalize.ignore_fields must be a list of "
                                "non-empty strings or null")
                    target[key] = list(val)
                else:
                    raise PolicyError("normalize.ignore_fields must be a "
                                      "list of strings or null")
            elif path in ("aliases.tool", "aliases.args"):
                target[key.replace("aliases.", "")] = _validate_str_list(path, val)
            else:  # pragma: no cover - defensive
                raise PolicyError("unhandled policy key %s" % path)


def from_dict(data: dict, source: str = "<dict>") -> Policy:
    policy = Policy(source=source)
    _apply(policy, data)
    return policy


def load(path) -> Policy:
    """Load and validate a policy JSON file."""
    p = pathlib.Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError("cannot read policy %s: %s" % (p, exc.strerror or exc))
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError("policy %s is not valid JSON (line %d, col %d): %s"
                          % (p, exc.lineno, exc.colno, exc.msg))
    return from_dict(data, source=str(p))
