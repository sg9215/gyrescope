"""Policy loading, validation and default behavior tests."""

import json

import pytest

import gyrescope.policy as policy_mod
from gyrescope.policy import Policy, PolicyError, from_dict, load


def write_policy(tmp_path, data):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


# --- defaults -------------------------------------------------------------

def test_empty_dict_policy_is_valid_and_means_defaults():
    p = from_dict({})
    assert p.repeat["min_repeats"] == 3
    assert p.cycle["max_period"] == 8
    assert p.fuzzy["min_similarity"] == 0.80
    assert p.limits["max_events"] == 100000


def test_summary_is_flat_and_complete():
    p = Policy()
    s = p.summary()
    assert s["repeat.min_repeats"] == 3
    assert s["warn_ratio"] == 0.8
    assert s["aliases.tool"] == ["tool", "name", "tool_name"]


# --- strictness -----------------------------------------------------------

def test_unknown_top_level_key_rejected():
    with pytest.raises(PolicyError, match="unknown policy key"):
        from_dict({"repeet": {}})


def test_unknown_nested_key_rejected():
    with pytest.raises(PolicyError, match="unknown key 'min_repeats_x'"):
        from_dict({"repeat": {"min_repeats_x": 3}})


def test_wrong_type_rejected():
    with pytest.raises(PolicyError, match="must be an int"):
        from_dict({"repeat": {"min_repeats": "3"}})


def test_bool_is_not_an_int():
    with pytest.raises(PolicyError):
        from_dict({"repeat": {"min_repeats": True}})


def test_section_must_be_object():
    with pytest.raises(PolicyError, match="must be an object"):
        from_dict({"repeat": 5})


def test_root_must_be_object():
    with pytest.raises(PolicyError, match="root must be a JSON object"):
        from_dict([1, 2, 3])


# --- bounds ---------------------------------------------------------------

@pytest.mark.parametrize("data,match", [
    ({"repeat": {"min_repeats": 1}}, "out of bounds"),
    ({"repeat": {"min_repeats": 9999}}, "out of bounds"),
    ({"cycle": {"max_period": 0}}, "out of bounds"),
    ({"cycle": {"max_period": 100}}, "out of bounds"),
    ({"fuzzy": {"min_similarity": 1.5}}, "out of bounds"),
    ({"fuzzy": {"min_similarity": -0.1}}, "out of bounds"),
    ({"limits": {"max_events": 0}}, "out of bounds"),
    ({"warn_ratio": 0.1}, "out of bounds"),
    ({"warn_ratio": 1.5}, "out of bounds"),
])
def test_out_of_bounds_values_rejected(data, match):
    with pytest.raises(PolicyError, match=match):
        from_dict(data)


def test_boundary_values_accepted():
    p = from_dict({"repeat": {"min_repeats": 2},
                   "cycle": {"max_period": 64},
                   "fuzzy": {"min_similarity": 1.0},
                   "warn_ratio": 1.0})
    assert p.repeat["min_repeats"] == 2
    assert p.cycle["max_period"] == 64
    assert p.fuzzy["min_similarity"] == 1.0


# --- partial overrides ----------------------------------------------------

def test_partial_override_merges_with_defaults():
    p = from_dict({"repeat": {"min_repeats": 5}})
    assert p.repeat["min_repeats"] == 5
    assert p.repeat["window"] == 50  # sibling untouched


def test_progress_enabled_values():
    for ok in ("auto", "on", "off"):
        assert from_dict({"progress": {"enabled": ok}}).progress["enabled"] == ok
    with pytest.raises(PolicyError):
        from_dict({"progress": {"enabled": "maybe"}})


def test_progress_field_custom():
    p = from_dict({"progress": {"field": "world_hash"}})
    assert p.progress["field"] == "world_hash"


def test_progress_field_must_be_nonempty():
    with pytest.raises(PolicyError):
        from_dict({"progress": {"field": "  "}})


def test_ignore_fields_replaces_defaults_with_list():
    p = from_dict({"normalize": {"ignore_fields": ["ts", "custom"]}})
    assert p.normalize["ignore_fields"] == ["ts", "custom"]


def test_ignore_fields_null_keeps_defaults():
    p = from_dict({"normalize": {"ignore_fields": None}})
    assert p.normalize["ignore_fields"] is None


def test_ignore_fields_bad_entry_rejected():
    with pytest.raises(PolicyError):
        from_dict({"normalize": {"ignore_fields": ["", 3]}})


def test_alias_override():
    p = from_dict({"aliases": {"tool": ["fn"], "args": ["payload"]}})
    assert p.aliases["tool"] == ["fn"]
    assert p.aliases["args"] == ["payload"]


def test_alias_unknown_key_rejected():
    with pytest.raises(PolicyError):
        from_dict({"aliases": {"fn": ["tool"]}})


def test_alias_empty_list_rejected():
    with pytest.raises(PolicyError):
        from_dict({"aliases": {"tool": []}})


# --- file loading ---------------------------------------------------------

def test_load_valid_file(tmp_path):
    path = write_policy(tmp_path, {"repeat": {"min_repeats": 4}})
    p = load(path)
    assert p.repeat["min_repeats"] == 4
    assert p.source == path


def test_load_invalid_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(PolicyError, match="not valid JSON"):
        load(p)


def test_load_missing_file(tmp_path):
    with pytest.raises(PolicyError, match="cannot read policy"):
        load(tmp_path / "missing.json")


def test_load_directory_as_policy(tmp_path):
    with pytest.raises(PolicyError):
        load(tmp_path)


def test_defaults_constant_not_mutated_by_load():
    before = json.dumps(policy_mod.DEFAULTS, sort_keys=True)
    p = from_dict({"repeat": {"min_repeats": 9}, "aliases": {"tool": ["x"]}})
    assert p.repeat["min_repeats"] == 9
    after = json.dumps(policy_mod.DEFAULTS, sort_keys=True)
    assert before == after  # defaults stay pristine for the next caller
