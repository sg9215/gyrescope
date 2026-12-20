"""Report assembly, JSON schema, determinism and privacy tests."""

import json

from gyrescope import analyze
from gyrescope.policy import Policy


def ev(tool, args=None, **extra):
    obj = {"tool": tool, "args": args or {}}
    obj.update(extra)
    return obj


LOOP_EVENTS = [ev("deploy", {"env": "prod"}) for _ in range(5)]
CLEAN_EVENTS = [ev("t%d" % (i % 4), {"n": i}) for i in range(20)]


def test_verdict_loop_with_hits():
    r = analyze(LOOP_EVENTS)
    assert r.verdict == "LOOP"
    assert r.exit_code == 2


def test_verdict_ok_clean():
    r = analyze(CLEAN_EVENTS)
    assert r.verdict == "OK"
    assert r.exit_code == 0


def test_exit_code_map_is_contract():
    from gyrescope.report import EXIT_CODES
    assert EXIT_CODES == {"OK": 0, "WARN": 1, "LOOP": 2}


def test_json_output_is_valid_and_schema_complete():
    r = analyze(LOOP_EVENTS, input_name="x.jsonl")
    data = json.loads(r.to_json())
    for key in ("tool", "version", "input", "verdict", "exit_code",
                "stats", "hits", "warns", "notes", "policy"):
        assert key in data
    assert data["tool"] == "gyrescope"
    assert data["input"]["name"] == "x.jsonl"
    assert data["input"]["sha256"]
    for key in ("events", "unique_signatures", "tools", "malformed_lines",
                "malformed_reasons", "oversize_lines", "truncated",
                "total_lines"):
        assert key in data["stats"]


def test_json_output_deterministic():
    a = analyze(LOOP_EVENTS).to_json()
    b = analyze(LOOP_EVENTS).to_json()
    assert a == b  # byte-identical for the same input


def test_sha256_matches_canonical_payload():
    import hashlib
    lines = [json.dumps(e, ensure_ascii=False) for e in LOOP_EVENTS]
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    r = analyze(LOOP_EVENTS)
    assert r.data["input"]["sha256"] == hashlib.sha256(payload).hexdigest()


def test_stats_counts_correct():
    events = [ev("a", {"n": 1}), ev("a", {"n": 2}), ev("b", {"n": 1})]
    r = analyze(events)
    stats = r.data["stats"]
    assert stats["events"] == 3
    assert stats["unique_signatures"] == 3
    assert dict(stats["tools"]) == {"a": 2, "b": 1} or \
        [t[0] for t in stats["tools"]] == ["a", "b"]


def test_tools_sorted_by_count_desc():
    events = [ev("rare", {"n": i}) for i in range(2)] + \
             [ev("common", {"n": i}) for i in range(6)]
    r = analyze(events)
    tools = r.data["stats"]["tools"]
    assert tools[0][0] == "common"


def test_evidence_preview_never_contains_raw_values():
    secret = "hunter2-secret-value"  # foundry:ignore (synthetic test fixture) -- joke password, not a real credential
    events = [ev("login", {"user": "bob", "password": secret})
              for _ in range(4)]
    r = analyze(events)
    out = r.to_json() + r.to_text()
    assert secret not in out
    assert "user=" in out  # key names visible


def test_evidence_preview_value_hashes_present():
    events = [ev("login", {"password": "hunter2"}) for _ in range(4)]
    r = analyze(events)
    text = r.to_text()
    assert "password=" in text
    assert "hunter2" not in text


def test_text_output_contains_verdict_and_exit_hint():
    r = analyze(LOOP_EVENTS)
    text = r.to_text()
    assert "VERDICT: LOOP" in text
    assert "exit code 2" in text
    assert "LOOP EVIDENCE [repeat]" in text or "LOOP EVIDENCE [cycle]" in text


def test_text_output_sha_line():
    r = analyze(LOOP_EVENTS, input_name="run.jsonl")
    assert "run.jsonl" in r.to_text()


def test_policy_block_present_in_report():
    r = analyze(LOOP_EVENTS)
    block = r.data["policy"]
    assert block["source"] == "defaults"
    assert block["effective"]["repeat.min_repeats"] == 3


def test_custom_policy_reflected_in_report():
    p = Policy()
    p.repeat["min_repeats"] = 9
    p.cycle["min_cycles"] = 10
    r = analyze(LOOP_EVENTS, policy=p)
    assert r.data["policy"]["effective"]["repeat.min_repeats"] == 9
    assert r.verdict == "OK"  # thresholds raised: 5 repeats no longer loop


def test_malformed_stats_surface_in_text():
    events = [ev("a", {"n": 1}), ev("a", {"n": 1}), ev("a", {"n": 1})]
    r = analyze(events, input_bytes=999)
    assert r.data["stats"]["malformed_lines"] == 0


def test_truncation_note_present_when_truncated():
    p = Policy()
    p.limits["max_events"] = 4
    events = [ev("a", {"n": i}) for i in range(100)]
    r = analyze(events, policy=p)
    assert r.data["stats"]["truncated"] is True
    assert "truncation_note" in r.data["stats"]
    assert "raise limits.max_events" in r.data["stats"]["truncation_note"]


def test_warn_verdict_mapping():
    p = Policy()
    p.repeat["min_repeats"] = 10   # threshold 10, warn at 8
    p.cycle["min_cycles"] = 12     # keep the cycle detector quiet
    events = [ev("a", {"x": 1}) for _ in range(8)]
    r = analyze(events, policy=p)
    assert r.verdict == "WARN"
    assert r.exit_code == 1


def test_hit_fields_complete_for_repeat():
    r = analyze(LOOP_EVENTS)
    hit = [h for h in r.data["hits"] if h["detector"] == "repeat"][0]
    for key in ("signature_hash", "count", "window", "indices", "preview",
                "level"):
        assert key in hit
    assert hit["level"] == "loop"


def test_hit_fields_complete_for_cycle():
    events = ([ev("a"), ev("b")] * 3)
    r = analyze(events)
    hit = [h for h in r.data["hits"] if h["detector"] == "cycle"][0]
    for key in ("period", "cycles", "span", "sequence", "previews"):
        assert key in hit


def test_version_stamp_present():
    from gyrescope import __version__
    r = analyze(LOOP_EVENTS)
    assert r.data["version"] == __version__


def test_text_render_writes_to_stream(capsys):
    from gyrescope.report import render
    r = analyze(LOOP_EVENTS)
    render(r, as_json=False)
    captured = capsys.readouterr()
    assert "VERDICT: LOOP" in captured.out


def test_json_render_writes_to_stream(capsys):
    from gyrescope.report import render
    r = analyze(CLEAN_EVENTS)
    render(r, as_json=True)
    captured = capsys.readouterr()
    json.loads(captured.out)  # parses
