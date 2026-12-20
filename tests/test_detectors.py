"""Detector behavior tests: repeat, cycle, fuzzy, progress + thresholds."""

import json

from gyrescope import analyze
from gyrescope.normalize import NormalizeConfig
from gyrescope.policy import Policy
from gyrescope.detectors import (cycle_detector, fuzzy_detector,
                                 progress_detector, repeat_detector,
                                 run_detectors)


def ev(tool, args=None, **extra):
    obj = {"tool": tool, "args": args or {}}
    obj.update(extra)
    return obj


def make_policy(**over):
    p = Policy()
    sections = {"repeat": p.repeat, "cycle": p.cycle, "fuzzy": p.fuzzy,
                "progress": p.progress, "normalize": p.normalize,
                "limits": p.limits}
    for k, v in over.items():
        section, key = k.split("__")
        sections[section][key] = v
    return p


def detectors_only(policy, events, detector):
    cfg = NormalizeConfig()
    h1, w1 = repeat_detector(events, cfg, policy.repeat, policy.warn_ratio)
    h2, w2 = cycle_detector(events, cfg, policy.cycle, policy.warn_ratio)
    h3, w3, _ = fuzzy_detector(events, cfg, policy.fuzzy, policy.warn_ratio)
    h4, w4 = progress_detector(events, cfg, policy.progress, policy.warn_ratio)
    mapping = {1: (h1, w1), 2: (h2, w2), 3: (h3, w3), 4: (h4, w4)}
    return mapping[detector]


# --- repeat detector ------------------------------------------------------

def test_repeat_fires_at_threshold():
    p = make_policy()
    events = [ev("deploy", {"env": "prod"}) for _ in range(3)]
    hits, warns = detectors_only(p, events, 1)
    assert len(hits) == 1 and hits[0]["count"] == 3


def test_repeat_below_threshold_no_hit():
    p = make_policy()
    events = [ev("deploy", {"env": "prod"}) for _ in range(2)]
    hits, warns = detectors_only(p, events, 1)
    assert hits == []


def test_repeat_warn_at_80pct():
    p = make_policy()
    events = [ev("deploy", {"env": "prod"}) for _ in range(2)]
    hits, warns = detectors_only(p, events, 1)
    assert hits == [] and len(warns) == 1


def test_repeat_window_resets():
    p = make_policy(repeat__window=5)
    events = ([ev("a", {"n": 1})] * 3
              + [ev("filler", {"n": i}) for i in range(10)]
              + [ev("a", {"n": 1})] * 2)
    hits, warns = detectors_only(p, events, 1)
    # the early 3-in-a-window hit is real and reported once with its own
    # indices; after the window slides, no SECOND hit is emitted
    assert len(hits) == 1
    assert hits[0]["indices"] == [0, 1, 2]
    assert hits[0]["count"] == 3


def test_repeat_indices_are_absolute():
    p = make_policy(repeat__window=50)
    events = [ev("filler", {"n": i}) for i in range(7)] + \
             [ev("loop", {"x": 1}) for _ in range(3)]
    hits, _ = detectors_only(p, events, 1)
    assert hits[0]["indices"] == [7, 8, 9]


def test_repeat_counted_against_threshold_once():
    p = make_policy()
    events = [ev("a", {"n": 1}) for _ in range(50)]
    hits, _ = detectors_only(p, events, 1)
    assert len(hits) == 1  # one evidence entry, not 48


def test_distinct_args_never_repeat_hit():
    p = make_policy()
    events = [ev("a", {"n": i}) for i in range(50)]
    hits, warns = detectors_only(p, events, 1)
    assert hits == [] and warns == []


# --- cycle detector -------------------------------------------------------

def test_cycle_period_one():
    p = make_policy()
    events = [ev("same", {"x": 1}) for _ in range(4)]
    hits, _ = detectors_only(p, events, 2)
    assert hits and hits[0]["period"] == 1 and hits[0]["cycles"] == 4


def test_cycle_period_two():
    p = make_policy()
    pattern = [ev("a", {"x": 1}), ev("b", {"x": 2})]
    events = (pattern * 3) + [ev("z", {"x": 9})]  # noise after the cycle
    hits, _ = detectors_only(p, events, 2)
    assert hits and hits[0]["period"] == 2 and hits[0]["cycles"] == 3


def test_cycle_period_three():
    p = make_policy()
    pattern = [ev("a"), ev("b"), ev("c")]
    events = pattern * 4
    hits, _ = detectors_only(p, events, 2)
    assert hits and hits[0]["period"] == 3


def test_cycle_smallest_period_reported():
    p = make_policy()
    events = [ev("same", {"x": 1}) for _ in range(6)]
    hits, _ = detectors_only(p, events, 2)
    assert hits[0]["period"] == 1  # primitive period, not p=2 or 3


def test_cycle_needs_full_cycles():
    p = make_policy()
    events = [ev("a"), ev("b"), ev("a")]  # only 1.5 cycles of period 2
    hits, _ = detectors_only(p, events, 2)
    assert hits == []


def test_cycle_broken_by_noise_not_detected():
    p = make_policy()
    events = [ev("a"), ev("b"), ev("noise", {"n": 1}), ev("a"), ev("b"),
              ev("other", {"n": 2})]
    hits, _ = detectors_only(p, events, 2)
    assert hits == []  # documented limitation: exact periodicity only


def test_cycle_period_over_max_undetected():
    p = make_policy(cycle__max_period=3)
    pattern = [ev("t%d" % i) for i in range(6)]  # period 6
    events = pattern * 3
    hits, _ = detectors_only(p, events, 2)
    assert hits == []  # documented limitation


def test_cycle_too_short_sequence_no_crash():
    p = make_policy()
    for events in ([], [ev("a")], [ev("a"), ev("b")]):
        hits, warns = detectors_only(p, events, 2)
        assert hits == []


def test_cycle_suffix_of_long_transcript():
    p = make_policy()
    events = [ev("warmup", {"n": i}) for i in range(300)]
    pattern = [ev("a"), ev("b")]
    events += pattern * 4
    hits, _ = detectors_only(p, events, 2)
    assert hits and hits[0]["period"] == 2


# --- fuzzy detector -------------------------------------------------------

def test_fuzzy_same_tool_similar_args():
    p = make_policy()
    core = "timeout failures auth cache retry queue"
    events = [ev("search", {"query": "%s %s" % (w, core)})
              for w in ("flaky", "auth", "cache", "billing", "graph")]
    hits, _ = detectors_only(p, events, 3)
    assert hits and hits[0]["tool"] == "search"


def test_fuzzy_distinct_args_no_hit():
    p = make_policy()
    events = [ev("search", {"query": "unique-%d zebra quixotic" % i})
              for i in range(5)]
    hits, warns = detectors_only(p, events, 3)
    assert hits == []


def test_fuzzy_never_compares_across_tools():
    p = make_policy()
    core = "timeout failures auth cache retry queue billing graph"
    events = ([ev("search", {"query": w + " " + core})
               for w in ("flaky", "auth")]
              + [ev("fetch", {"query": w + " " + core})
                 for w in ("flaky", "auth")])
    hits, _ = detectors_only(p, events, 3)
    # each tool alone has 1 pair (< min_pairs=3); a buggy cross-tool
    # comparison would merge them into 8 events and fire
    assert hits == []


def test_fuzzy_identical_sigs_are_not_its_job():
    p = make_policy()
    events = [ev("same", {"x": 1}) for _ in range(5)]
    hits, _ = detectors_only(p, events, 3)
    assert hits == []  # exact repeats belong to the repeat detector


def test_fuzzy_budget_note_when_exhausted():
    p = make_policy(fuzzy__budget=100)
    events = [ev("t", {"pad": " ".join("w%d" % j for j in range(20)),
                           "n": i}) for i in range(200)]
    hits, warns, notes = fuzzy_detector(
        events, NormalizeConfig(), p.fuzzy, p.warn_ratio)
    # budget may or may not exhaust depending on pair dedupe; if it does,
    # the note must say so honestly
    if any("budget" in n for n in notes):
        assert "incomplete" in " ".join(notes)


def test_fuzzy_similarity_boundary():
    p = make_policy(fuzzy__min_similarity=0.9, fuzzy__min_pairs=2)
    events = [ev("t", {"q": "alpha beta gamma delta epsilon"}),
              ev("t", {"q": "alpha beta gamma delta zeta"}),
              ev("t", {"q": "alpha beta gamma delta eta"})]
    hits, _ = detectors_only(p, events, 3)
    # 8 common of 10 tokens -> 0.8 < 0.9: no hit
    assert hits == []


# --- progress detector ----------------------------------------------------

def test_progress_fires_when_state_frozen():
    p = make_policy()
    events = [ev("probe", {"n": i}, state="hash-stable") for i in range(6)]
    hits, _ = detectors_only(p, events, 4)
    assert hits and hits[0]["state_hash"]
    assert set(hits[0]["tools"]) == {"probe"}


def test_progress_quiet_when_state_moves():
    p = make_policy()
    events = [ev("probe", {"n": i}, state="h-%d" % i) for i in range(6)]
    hits, warns = detectors_only(p, events, 4)
    assert hits == [] and warns == []


def test_progress_inert_without_field():
    p = make_policy()
    events = [ev("probe", {"n": i}) for i in range(10)]
    hits, warns = detectors_only(p, events, 4)
    assert hits == [] and warns == []


def test_progress_disabled_by_policy():
    p = make_policy(progress__enabled="off")
    events = [ev("probe", {"n": i}, state="frozen") for i in range(6)]
    hits, _ = detectors_only(p, events, 4)
    assert hits == []


def test_progress_forced_on_sparse_field():
    p = make_policy(progress__enabled="on")
    events = [ev("probe", {"n": i}, state="frozen") for i in range(4)]
    events += [ev("other", {"n": i}) for i in range(20)]  # 17% coverage
    hits, _ = detectors_only(p, events, 4)
    # "on" overrides the sparsity guard -> still evaluates and fires
    assert hits != []


def test_progress_dict_state_canonicalized():
    p = make_policy()
    events = [ev("probe", {"n": i}, state={"cursor": 0, "page": 1})
              for i in range(5)]
    hits, _ = detectors_only(p, events, 4)
    assert hits


# --- run_detectors integration -------------------------------------------

def test_run_detectors_merges_all():
    p = Policy()
    events = ([ev("deploy", {"env": "x"}) for _ in range(4)])
    hits, warns, notes = run_detectors(events, NormalizeConfig(), p)
    detectors = {h["detector"] for h in hits}
    assert "repeat" in detectors and "cycle" in detectors


def test_empty_events_all_detectors_quiet():
    p = Policy()
    hits, warns, notes = run_detectors([], NormalizeConfig(), p)
    assert hits == [] and warns == []


def test_hits_marked_loop_level():
    p = Policy()
    events = [ev("a", {"x": 1}) for _ in range(5)]
    hits, _, _ = run_detectors(events, NormalizeConfig(), p)
    assert all(h["level"] == "loop" for h in hits)
