"""Sample generator tests: determinism, kinds, and self-consistency."""

import json

import pytest

from gyrescope import analyze
from gyrescope.sample import KINDS, generate


def test_kinds_constant():
    assert KINDS == ("clean", "repeat", "cycle", "fuzzy")


def test_generate_unknown_kind_raises():
    with pytest.raises(ValueError, match="unknown kind"):
        generate("spiral", 10)


def test_generate_zero_events_raises():
    with pytest.raises(ValueError, match="events must be >= 1"):
        generate("clean", 0)


@pytest.mark.parametrize("kind", KINDS)
def test_generate_event_count_exact(kind):
    text = generate(kind, 37, seed=3)
    lines = text.strip().splitlines()
    assert len(lines) == 37


@pytest.mark.parametrize("kind", KINDS)
def test_generate_lines_are_valid_events(kind):
    text = generate(kind, 20, seed=1)
    for raw in text.strip().splitlines():
        obj = json.loads(raw)
        assert isinstance(obj["tool"], str) and obj["tool"]
        assert "args" in obj
        assert "ts" in obj and "call_id" in obj  # noise fields present


def test_same_seed_byte_identical():
    assert generate("cycle", 50, seed=9) == generate("cycle", 50, seed=9)


def test_different_seed_different_bytes():
    assert generate("cycle", 50, seed=9) != generate("cycle", 50, seed=10)


def test_engine_finds_planted_loops():
    for kind in ("repeat", "cycle", "fuzzy"):
        text = generate(kind, 60, seed=11)
        r = analyze([json.loads(l) for l in text.strip().splitlines()])
        assert r.verdict == "LOOP", "%s sample must be LOOP" % kind


def test_engine_clears_clean_sample():
    text = generate("clean", 200, seed=11)
    r = analyze([json.loads(l) for l in text.strip().splitlines()])
    assert r.verdict == "OK", "clean sample must be OK, got %s: %s" % (
        r.verdict, r.to_text())


def test_noise_fields_do_not_trigger_false_loops():
    # ts/call_id/attempt vary per line; a signature-blind engine would
    # scream "no exact repeats ever" -- ours must ignore them.
    text = generate("repeat", 30, seed=2)
    events = [json.loads(l) for l in text.strip().splitlines()]
    r = analyze(events)
    assert r.verdict == "LOOP"
    assert all("ts" not in h.get("preview", "") for h in r.data["hits"])
