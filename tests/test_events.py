"""Transcript loading tests: parsing, aliases, limits, honest truncation."""

import io
import json

import pytest

from gyrescope.events import (LoadStats, LoadedEvent, MalformedTranscript,
                              TranscriptTooLarge, read_transcript)
from gyrescope.policy import Policy


def small_policy(**over):
    p = Policy()
    p.limits.update({"max_bytes": 1 << 20, "max_events": 10000,
                     "max_line_bytes": 65536})
    for k, v in over.items():
        section, key = k.split("__")
        p[section][key] = v
    return p


def line(**obj):
    return json.dumps(obj)


# --- basic parsing --------------------------------------------------------

def test_basic_transcript_parses():
    text = "\n".join([
        line(tool="search", args={"q": "x"}),
        line(tool="read", args={"path": "a"}),
    ]) + "\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.parsed == 2
    assert events[0].tool == "search"
    assert events[0].args == {"q": "x"}
    assert events[1].index == 1


def test_blank_and_whitespace_lines_skipped():
    text = "\n\n   \n" + line(tool="a") + "\n\t\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.parsed == 1
    assert stats.total_lines == 5


def test_line_numbers_are_preserved():
    text = "\n\n" + line(tool="a") + "\n"
    events, _ = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert events[0].line_no == 3


def test_bom_stripped():
    text = "\ufeff" + line(tool="a") + "\n"  # BOM written via escape
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.parsed == 1


def test_crlf_handled():
    text = (line(tool="a") + "\r\n" + line(tool="b") + "\r\n")
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.parsed == 2


def test_no_trailing_newline_ok():
    text = line(tool="a")
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.parsed == 1


# --- aliases --------------------------------------------------------------

@pytest.mark.parametrize("alias", ["tool", "name", "tool_name"])
def test_tool_aliases(alias):
    text = line(**{alias: "search"}) + "\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.parsed == 1 and events[0].tool == "search"


@pytest.mark.parametrize("alias", ["args", "arguments", "parameters", "input"])
def test_args_aliases(alias):
    text = line(tool="t", **{alias: {"k": 1}}) + "\n"
    events, _ = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert events[0].args == {"k": 1}


def test_first_tool_alias_wins():
    text = line(tool="primary", name="secondary") + "\n"
    events, _ = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert events[0].tool == "primary"


def test_alias_override_via_policy():
    p = small_policy()
    p.aliases["tool"] = ["fn"]
    text = line(fn="search", tool="ignored") + "\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), p)
    assert events[0].tool == "search"


def test_custom_progress_field():
    p = small_policy()
    p.progress["field"] = "world_hash"
    text = line(tool="a", world_hash="abc123") + "\n"
    events, _ = read_transcript(io.BytesIO(text.encode()), p)
    assert events[0].state == "abc123"


# --- malformed inputs -----------------------------------------------------

def test_malformed_lines_counted_not_fatal():
    text = "{not json\n" + line(tool="a") + "\n[1,2]\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.parsed == 1
    assert stats.malformed == 2
    assert "not-an-object" in stats.malformed_reasons


def test_empty_file_zero_events():
    events, stats = read_transcript(io.BytesIO(b""), small_policy())
    assert events == []
    assert stats.parsed == 0
    assert stats.total_lines == 0


def test_non_object_lines_are_malformed():
    for fragment in ("[1,2]", "42", '"str"', "null", "true"):
        _, stats = read_transcript(io.BytesIO(fragment.encode()),
                                   small_policy())
        assert stats.malformed == 1


def test_missing_tool_is_malformed():
    text = line(args={"q": 1}) + "\n"
    _, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.malformed == 1
    assert stats.malformed_reasons.get("missing-tool") == 1


def test_blank_tool_is_malformed():
    text = line(tool="   ") + "\n"
    _, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.malformed == 1


def test_non_string_tool_is_malformed():
    text = line(tool=42) + "\n"
    _, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.malformed == 1


def test_nan_rejected():
    text = '{"tool":"a","args":{"x":NaN}}\n'
    _, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.malformed == 1


def test_infinity_rejected():
    text = '{"tool":"a","args":{"x":Infinity}}\n'
    _, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.malformed == 1


def test_duplicate_keys_rejected():
    text = '{"tool":"a","tool":"b"}\n'
    _, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert stats.malformed == 1


def test_invalid_utf8_counted_as_malformed():
    text = b'{"tool":"a","args":{"x":"\xff\xfe"}}\n'
    _, stats = read_transcript(io.BytesIO(text), small_policy())
    assert stats.malformed == 1


def test_deep_nesting_malformed_not_crash():
    depth = 100000
    # default policy: 1 MiB line cap; this ~200 KB line fits under it
    text = '{"tool":"a","args":' + "[" * depth + "]" * depth + "}\n"
    _, stats = read_transcript(io.BytesIO(text.encode()), Policy())
    assert stats.malformed == 1  # RecursionError caught -> malformed


def test_strict_mode_raises_on_first_malformed():
    text = "{oops\n" + line(tool="a") + "\n"
    with pytest.raises(MalformedTranscript):
        read_transcript(io.BytesIO(text.encode()), small_policy(),
                        strict=True)


def test_strict_mode_allows_clean_file():
    text = line(tool="a") + "\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), small_policy(),
                                    strict=True)
    assert stats.parsed == 1


# --- limits ---------------------------------------------------------------

def test_oversize_line_counted():
    p = small_policy()
    p.limits["max_line_bytes"] = 64
    text = line(tool="a", args={"pad": "x" * 500}) + "\n" + line(tool="b") + "\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), p)
    assert stats.oversize_lines == 1
    assert stats.parsed == 1


def test_strict_oversize_raises():
    p = small_policy()
    p.limits["max_line_bytes"] = 64
    text = line(tool="a", args={"pad": "x" * 500}) + "\n"
    with pytest.raises(MalformedTranscript, match="max_line_bytes"):
        read_transcript(io.BytesIO(text.encode()), p, strict=True)


def test_max_events_truncates_honestly():
    p = small_policy()
    p.limits["max_events"] = 10
    text = "\n".join(line(tool="a", args={"n": i}) for i in range(50)) + "\n"
    events, stats = read_transcript(io.BytesIO(text.encode()), p)
    assert stats.parsed == 10
    assert stats.truncated is True
    assert "truncated-note" in stats.malformed_reasons


def test_bytes_cap_raises():
    p = small_policy()
    p.limits["max_bytes"] = 100
    text = line(tool="a", args={"pad": "x" * 500})
    with pytest.raises(TranscriptTooLarge):
        read_transcript(io.BytesIO(text.encode()), p)


# --- paths and stats ------------------------------------------------------

def test_path_source(tmp_path):
    p = tmp_path / "t.jsonl"
    p.write_text(line(tool="a") + "\n", encoding="utf-8")
    events, stats = read_transcript(str(p), small_policy())
    assert stats.parsed == 1
    assert stats.sha256


def test_missing_path_raises_oserror(tmp_path):
    with pytest.raises(OSError, match="cannot read transcript"):
        read_transcript(str(tmp_path / "nope.jsonl"), small_policy())


def test_directory_path_raises_oserror(tmp_path):
    with pytest.raises(OSError):
        read_transcript(str(tmp_path), small_policy())


def test_stdin_source(monkeypatch):
    text = line(tool="a") + "\n"
    fake = io.TextIOWrapper(io.BytesIO(text.encode()), encoding="utf-8")
    monkeypatch.setattr("sys.stdin", fake)
    events, stats = read_transcript("-", small_policy())
    assert stats.parsed == 1


def test_sha256_recorded():
    text = line(tool="a") + "\n"
    _, stats = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert len(stats.sha256) == 64


def test_extra_fields_kept_in_extra():
    text = line(tool="a", custom_marker="hello") + "\n"
    events, _ = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert events[0].extra.get("custom_marker") == "hello"


def test_state_defaults_to_none():
    text = line(tool="a") + "\n"
    events, _ = read_transcript(io.BytesIO(text.encode()), small_policy())
    assert events[0].state is None
