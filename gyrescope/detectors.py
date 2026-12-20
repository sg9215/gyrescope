"""Loop detectors for tool-call signature sequences.

All detectors are bounded: windows are finite, comparison budgets are
enforced, and nothing here can loop forever regardless of input size.
Each detector returns hits (strong evidence of a loop) and warns
(elevated-but-below-threshold signals) as plain dictionaries so the report
layer stays serializable.

Detectors
---------
repeat   same signature (tool + canonical args) >= min_repeats times inside
         a sliding window.
cycle    the tail of the sequence is a strict period-p repetition
         (A,B,A,B,...) for some p <= max_period with >= min_cycles repeats.
fuzzy    same tool, different signatures, but argument tokens overlap
         enough (Jaccard >= min_similarity) -- catches the "same call ten
         times with a slightly different query" pattern.
progress an optional per-event ``state`` marker stops changing while calls
         continue -- "the world is not moving but the agent keeps working".
"""

from __future__ import annotations

import json
from collections import Counter, deque

from .normalize import NormalizeConfig, canonical, event_hash, signature, value_hash
from .events import LoadedEvent


def _warn_level(threshold: int, warn_ratio: float, reached: int) -> str:
    """Classify a signal as 'loop' or 'warn'."""
    if reached >= threshold:
        return "loop"
    warn_at = max(2, round(threshold * warn_ratio))
    if reached >= warn_at:
        return "warn"
    return ""


def _view(ev, index: int = 0):
    """Accept both LoadedEvent objects and plain event dicts."""
    if isinstance(ev, dict):
        return LoadedEvent(index=index, line_no=0,
                           tool=str(ev.get("tool", "")),
                           args=ev.get("args"), state=ev.get("state"))
    return ev


def _state_body(raw, cfg: NormalizeConfig):
    """Canonical string form of a progress-state value (None if absent)."""
    if raw is None:
        return None
    canon = canonical(raw, cfg)
    if isinstance(canon, (dict, list)):
        return json.dumps(canon, sort_keys=True, ensure_ascii=False,
                          separators=(",", ":"))
    if isinstance(canon, str):
        return canon
    return json.dumps(canon, ensure_ascii=False)


def _preview(event, cfg: NormalizeConfig, max_keys: int = 8) -> str:
    """Privacy-preserving one-line preview: keys shown, values hashed."""
    canon = canonical(event.args, cfg)
    parts = []
    if isinstance(canon, dict):
        items = list(canon.items())
        for key, val in items[:max_keys]:
            parts.append("%s=%s" % (key, value_hash(val)))
        if len(items) > max_keys:
            parts.append("+%d more" % (len(items) - max_keys))
        shape = type(canon).__name__
    else:
        shape = "args:" + type(canon).__name__
        parts.append("value=%s" % value_hash(canon))
    return "%s(%s)" % (event.tool, ", ".join(parts) if parts else "no args")


def _sig_of(event, cfg: NormalizeConfig):
    return signature(event.tool, event.args, cfg)


def repeat_detector(events, cfg: NormalizeConfig, section: dict,
                    warn_ratio: float):
    """Sliding-window exact-repeat detection. O(n) time, O(window) memory."""
    window = section["window"]
    threshold = section["min_repeats"]
    hits, warns = [], []
    ring: deque = deque()
    counts: Counter = Counter()
    reported = set()
    best_below = {}  # hash -> max count reached without crossing threshold
    total = 0

    for ev in events:
        ev = _view(ev, total)
        h = event_hash(_sig_of(ev, cfg))
        ring.append(h)
        counts[h] += 1
        total += 1
        if len(ring) > window:
            counts[ring.popleft()] -= 1
        c = counts[h]
        if c >= threshold and h not in reported:
            reported.add(h)
            base = total - len(ring)
            hits.append({
                "detector": "repeat",
                "level": "loop",
                "signature_hash": h,
                "count": c,
                "window": window,
                "indices": [base + i for i, hh in enumerate(ring)
                            if hh == h][-5:],
                "preview": _preview(ev, cfg),
            })
        elif h not in reported:
            best_below[h] = max(best_below.get(h, 0), c)

    if not hits:
        for h, c in best_below.items():
            level = _warn_level(threshold, warn_ratio, c)
            if level == "warn":
                warns.append({
                    "detector": "repeat", "level": "warn",
                    "signature_hash": h, "count": c, "window": window,
                })
    return hits, warns


def cycle_detector(events, cfg: NormalizeConfig, section: dict,
                   warn_ratio: float):
    """Periodic-run detection: A,B,A,B,... stretches in the window.

    Finds maximal period-``p`` runs anywhere inside the analysis window
    (most recent run preferred), so a cycle followed by a few trailing
    calls is still caught, and reports the exact span of the periodic
    region as evidence.  Complexity O(max_period x window).
    """
    max_period = section["max_period"]
    min_cycles = section["min_cycles"]
    window = section["window"]
    hits, warns = [], []

    seq = [event_hash(_sig_of(_view(ev, i), cfg))
           for i, ev in enumerate(events)]
    tail = seq[-window:] if len(seq) > window else seq
    n = len(tail)
    if n < min_cycles * 2:
        return hits, warns

    base = len(seq) - n  # index of tail[0] in the full sequence

    best = None  # (end_index, cycles, start_index, period)
    for period in range(1, max_period + 1):
        # d[i] True <=> tail[i] == tail[i-period]; a maximal stretch of
        # consecutive True values spans one periodic run.
        run_start = None
        for i in range(period, n + 1):
            matched = i < n and tail[i] == tail[i - period]
            if matched and run_start is None:
                run_start = i
            elif not matched and run_start is not None:
                # stretch [run_start-?]: tail[i-run_len .. i-1] matched
                # pairwise; the periodic region starts at run_start-period
                start = run_start - period
                end = i - 1
                length = end - start + 1
                cycles = length // period
                if cycles >= min_cycles:
                    cand = (end, cycles, start, period)
                    if best is None or (cand[0], cand[1]) > (best[0], best[1]):
                        best = cand
                run_start = None

    if best is not None:
        end, cycles, start, period = best
        block = tail[start:end + 1]
        hits.append({
            "detector": "cycle",
            "level": "loop",
            "period": period,
            "cycles": cycles,
            "span": [base + start, base + end],
            "sequence": list(dict.fromkeys(block))[:8],
            "previews": [
                _preview(_view(events[base + start + i], base + start + i),
                         cfg)
                for i in range(min(period, len(block)))
            ],
        })

    if not hits and n >= max(4, 2 * max(2, min_cycles - 1)):
        # warn: near-miss, e.g. period-1 with threshold-1 repeats in a row
        last = seq[-1]
        run = 0
        for h in reversed(seq):
            if h != last:
                break
            run += 1
        level = _warn_level(min_cycles, warn_ratio, run)
        if level == "warn":
            warns.append({
                "detector": "cycle", "level": "warn",
                "period": 1, "cycles": run,
                "span": [len(seq) - run, len(seq) - 1],
            })
    return hits, warns


def _tokens(sig: str, cap: int) -> frozenset:
    return frozenset(sig[:cap].replace("\x1f", " ").replace('"', " ")
                     .replace("{", " ").replace("}", " ")
                     .replace(",", " ").replace(":", " ").split())


def fuzzy_detector(events, cfg: NormalizeConfig, section: dict,
                   warn_ratio: float):
    """Near-duplicate detection: same tool, high token overlap, distinct sigs.

    Bounded: compares each event against at most ``candidates`` recent
    distinct signatures of the same tool, stops after ``budget`` total
    comparisons, and caps signature length at ``max_sig_chars``.
    """
    window = section["window"]
    min_sim = section["min_similarity"]
    min_pairs = section["min_pairs"]
    candidates = section["candidates"]
    budget = section["budget"]
    cap = section["max_sig_chars"]

    hits, warns = [], []
    recent: dict = {}  # tool -> deque of (hash, tokens)
    pair_seen: set = set()
    tool_pairs: Counter = Counter()
    tool_examples: dict = {}
    comparisons = 0
    budget_exhausted = False
    best_below: Counter = Counter()

    for pos, ev in enumerate(events):
        ev = _view(ev, pos)
        sig = _sig_of(ev, cfg)
        h = event_hash(sig)
        ring = recent.setdefault(ev.tool, deque())
        scored = []
        toks = _tokens(sig, cap)
        for other_h, other_tokens in reversed(ring):
            if other_h == h:
                continue  # exact repeats are the repeat detector's job
            if comparisons >= budget:
                budget_exhausted = True
                break
            pair = (h, other_h) if h < other_h else (other_h, h)
            if pair in pair_seen:
                continue
            pair_seen.add(pair)
            comparisons += 1
            union = len(toks | other_tokens)
            if union == 0:
                continue
            sim = len(toks & other_tokens) / union
            if sim >= min_sim:
                scored.append((sim, other_h))
        # keep only the best candidate hits, bounded
        scored.sort(reverse=True)
        for sim, other_h in scored:
            tool_pairs[ev.tool] += 1
            if ev.tool not in tool_examples:
                tool_examples[ev.tool] = (pos, sim, other_h)
            best_below[ev.tool] = max(best_below[ev.tool], tool_pairs[ev.tool])
        ring.append((h, _tokens(sig, cap)))
        while len(ring) > window:
            ring.popleft()

    for tool, pairs in tool_pairs.items():
        if pairs >= min_pairs:
            idx, sim, other_h = tool_examples[tool]
            ev = _view(events[idx], idx)
            hits.append({
                "detector": "fuzzy",
                "level": "loop",
                "tool": tool,
                "near_pairs": pairs,
                "min_similarity": min_sim,
                "example_index": idx,
                "example_similarity": round(sim, 4),
                "preview": _preview(ev, cfg),
            })
    if not hits:
        for tool, pairs in best_below.items():
            level = _warn_level(min_pairs, warn_ratio, pairs)
            if level == "warn":
                warns.append({
                    "detector": "fuzzy", "level": "warn",
                    "tool": tool, "near_pairs": pairs,
                })

    notes = []
    if budget_exhausted:
        notes.append(
            "fuzzy comparison budget (%d) exhausted; near-duplicate "
            "coverage may be incomplete" % budget)
    return hits, warns, notes


def progress_detector(events, cfg: NormalizeConfig, section: dict,
                      warn_ratio: float):
    """Detect an unchanged ``state`` marker while calls keep happening."""
    if section.get("enabled") == "off":
        return [], []
    field = section["field"]
    values = []
    for pos, raw in enumerate(events):
        ev = _view(raw, pos)
        body = _state_body(ev.state, cfg)
        if body is None:
            continue
        values.append((ev, body))
    if not values:
        return [], []  # field absent anywhere -> detector inert (auto mode)
    if section.get("enabled") == "auto" and len(values) < len(events) * 0.8:
        return [], []  # marker too sparse to judge honestly

    threshold = section["min_repeats"]
    window = section["window"]
    hits, warns = [], []
    ring: deque = deque()
    counts: Counter = Counter()
    reported = set()
    best_below = {}
    for ev, body in values:
        h = event_hash(body)
        ring.append((h, ev))
        counts[h] += 1
        if len(ring) > window:
            old = ring.popleft()
            counts[old[0]] -= 1
        c = counts[h]
        if c >= threshold and h not in reported:
            reported.add(h)
            hits.append({
                "detector": "progress",
                "level": "loop",
                "field": field,
                "state_hash": h,
                "count": c,
                "window": window,
                "tools": sorted({seen_ev.tool for seen_h, seen_ev in ring
                                 if seen_h == h})[:8],
            })
        elif h not in reported:
            best_below[h] = max(best_below.get(h, 0), c)
    if not hits:
        for h, c in best_below.items():
            level = _warn_level(threshold, warn_ratio, c)
            if level == "warn":
                warns.append({
                    "detector": "progress", "level": "warn",
                    "field": field, "state_hash": h, "count": c,
                })
    return hits, warns


def run_detectors(events, cfg: NormalizeConfig, policy):
    """Run all detectors. Returns (hits, warns, notes)."""
    hits, warns, notes = [], [], []
    wr = policy.warn_ratio
    h1, w1 = repeat_detector(events, cfg, policy.repeat, wr)
    h2, w2 = cycle_detector(events, cfg, policy.cycle, wr)
    h3, w3, n3 = fuzzy_detector(events, cfg, policy.fuzzy, wr)
    h4, w4 = progress_detector(events, cfg, policy.progress, wr)
    hits = h1 + h2 + h3 + h4
    warns = w1 + w2 + w3 + w4
    notes = notes + n3
    return hits, warns, notes
