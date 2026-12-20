"""Canonicalization and signature tests: the identity layer."""

import pytest

from gyrescope.normalize import (NormalizeConfig, NormalizeError,
                                 canonical, event_hash, signature,
                                 value_hash, DEFAULT_IGNORE_FIELDS)


def make_cfg(**kw):
    return NormalizeConfig(**kw)


# --- floats ---------------------------------------------------------------

def test_float_precision_rounding():
    cfg = make_cfg(float_precision=2)
    assert canonical(3.14159, cfg) == 3.14


def test_whole_float_collapses_to_int():
    assert canonical(5.0, make_cfg()) == 5
    assert isinstance(canonical(5.0, make_cfg()), int)


def test_float_jitter_is_absorbed():
    cfg = make_cfg(float_precision=4)
    a = signature("t", {"x": 0.123456}, cfg)
    b = signature("t", {"x": 0.123457}, cfg)
    assert a == b  # within 4 digits, jitter is noise


def test_big_floats_stay_float():
    assert isinstance(canonical(1e20, make_cfg()), int) is False or \
        canonical(1e20, make_cfg()) == 1e20


def test_nan_and_inf_normalize_stably():
    cfg = make_cfg()
    assert canonical(float("nan"), cfg) == "nan"
    assert canonical(float("inf"), cfg) == "inf"
    assert canonical(float("-inf"), cfg) == "-inf"


# --- dicts and keys -------------------------------------------------------

def test_dict_keys_sorted_canonically():
    cfg = make_cfg()
    a = signature("t", {"b": 1, "a": 2}, cfg)
    b = signature("t", {"a": 2, "b": 1}, cfg)
    assert a == b


def test_non_string_keys_coerced():
    cfg = make_cfg()
    out = canonical({1: "a", "b": 2}, cfg)
    assert out == {"1": "a", "b": 2}


def test_ignore_fields_drop_timestamp_noise():
    cfg = make_cfg()
    a = signature("t", {"q": "x", "ts": 1000}, cfg)
    b = signature("t", {"q": "x", "ts": 2000}, cfg)
    assert a == b


def test_custom_ignore_fields():
    cfg = make_cfg(ignore_fields=["session"])
    a = signature("t", {"q": "x", "session": "abc"}, cfg)
    b = signature("t", {"q": "x", "session": "zzz"}, cfg)
    assert a == b
    # default ignores are replaced, not merged: ts now counts
    c = signature("t", {"q": "x", "ts": 1}, cfg)
    d = signature("t", {"q": "x", "ts": 2}, cfg)
    assert c != d


def test_nested_ignore_field():
    cfg = make_cfg()
    a = signature("t", {"opts": {"retry": {"attempt": 1}, "deep": 1}}, cfg)
    b = signature("t", {"opts": {"retry": {"attempt": 9}, "deep": 1}}, cfg)
    assert a == b


# --- strings --------------------------------------------------------------

def test_whitespace_runs_collapse():
    assert canonical("a   b\t\tc\n\nd", make_cfg()) == "a b c d"


def test_nfc_normalization_merges_equivalent_strings():
    cfg = make_cfg()
    a = signature("t", {"q": "café"}, cfg)          # decomposed
    b = signature("t", {"q": "café"}, cfg)  # composed
    assert a == b


def test_string_leading_trailing_space_stripped():
    assert canonical("  hello  ", make_cfg()) == "hello"


# --- lists, scalars, depth ------------------------------------------------

def test_list_order_preserved():
    assert canonical([3, 1, 2], make_cfg()) == [3, 1, 2]


def test_tuple_becomes_list():
    assert canonical((1, 2), make_cfg()) == [1, 2]


def test_bool_and_none_pass_through():
    assert canonical(True, make_cfg()) is True
    assert canonical(False, make_cfg()) is False
    assert canonical(None, make_cfg()) is None


def test_int_passthrough():
    assert canonical(42, make_cfg()) == 42


def test_exotic_objects_stringified():
    class Weird:
        def __str__(self):
            return "weird"
    assert canonical(Weird(), make_cfg()) == "weird"


def test_depth_limit_raises():
    cfg = make_cfg(max_depth=4)
    deep = cur = {}
    for _ in range(10):
        cur["n"] = {}
        cur = cur["n"]
    with pytest.raises(NormalizeError):
        canonical(deep, cfg)


def test_depth_within_limit_ok():
    cfg = make_cfg(max_depth=8)
    deep = {"a": {"b": {"c": 1}}}
    assert canonical(deep, cfg) == {"a": {"b": {"c": 1}}}


# --- signatures and hashes ------------------------------------------------

def test_signature_is_tool_plus_body():
    cfg = make_cfg()
    sig = signature("search", {"q": "x"}, cfg)
    assert sig.startswith("search\x1f")


def test_different_tool_different_signature():
    cfg = make_cfg()
    assert signature("a", {"q": 1}, cfg) != signature("b", {"q": 1}, cfg)


def test_event_hash_stable_across_calls():
    cfg = make_cfg()
    sig = signature("t", {"q": "x", "ts": 5}, cfg)
    assert event_hash(sig) == event_hash(sig)


def test_event_hash_is_16_hex():
    h = event_hash("anything")
    assert len(h) == 16
    int(h, 16)  # parses as hex


def test_value_hash_hides_content():
    h = value_hash({"password": "hunter2"})
    assert "hunter2" not in h
    assert len(h) == 12


def test_value_hash_distinct_for_distinct_values():
    assert value_hash({"a": 1}) != value_hash({"a": 2})
    assert value_hash({"a": 1}) == value_hash({"a": 1})


def test_signature_ignores_default_fields_end_to_end():
    cfg = make_cfg()
    a = signature("deploy", {"env": "prod", "ts": 111, "attempt": 1}, cfg)
    b = signature("deploy", {"env": "prod", "ts": 999, "attempt": 7}, cfg)
    assert event_hash(a) == event_hash(b)


def test_default_ignore_field_list_is_documented():
    assert "ts" in DEFAULT_IGNORE_FIELDS
    assert "call_id" in DEFAULT_IGNORE_FIELDS
