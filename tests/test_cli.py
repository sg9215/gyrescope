"""CLI end-to-end tests: exit-code contract, JSON mode, error handling.

The exit-code contract is the product: 0=OK, 1=WARN, 2=LOOP, 64=usage,
65=strict parse error.  These tests run the real CLI as a subprocess.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(args, stdin=None, cwd=ROOT):
    return subprocess.run(
        [sys.executable, "-m", "gyrescope", *args],
        input=stdin, capture_output=True, text=True, cwd=str(cwd),
        timeout=120,
    )


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def jsonl(events):
    return "\n".join(json.dumps(e) for e in events) + "\n"


def ev(tool, args=None, **extra):
    obj = {"tool": tool, "args": args or {}}
    obj.update(extra)
    return obj


# --- check command --------------------------------------------------------

def test_check_clean_exit_zero(tmp_path):
    path = write(tmp_path, "clean.jsonl",
                 jsonl([ev("t%d" % (i % 5), {"n": i}) for i in range(30)]))
    proc = run(["check", path])
    assert proc.returncode == 0
    assert "VERDICT: OK" in proc.stdout


def test_check_loop_exit_two(tmp_path):
    path = write(tmp_path, "loop.jsonl", jsonl([ev("x", {"a": 1})] * 5))
    proc = run(["check", path])
    assert proc.returncode == 2
    assert "VERDICT: LOOP" in proc.stdout


def test_check_json_mode(tmp_path):
    path = write(tmp_path, "loop.jsonl", jsonl([ev("x", {"a": 1})] * 5))
    proc = run(["check", path, "--json"])
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["verdict"] == "LOOP"
    assert data["exit_code"] == 2


def test_check_stdin_dash(tmp_path):
    payload = jsonl([ev("x", {"a": 1})] * 5)
    proc = run(["check", "-"], stdin=payload)
    assert proc.returncode == 2


def test_check_missing_file_exit_64(tmp_path):
    proc = run(["check", str(tmp_path / "nope.jsonl")])
    assert proc.returncode == 64
    assert "cannot read transcript" in proc.stderr


def test_check_directory_exit_64(tmp_path):
    proc = run(["check", str(tmp_path)])
    assert proc.returncode == 64


def test_check_strict_malformed_exit_65(tmp_path):
    path = write(tmp_path, "bad.jsonl", "{oops\n")
    proc = run(["check", path, "--strict"])
    assert proc.returncode == 65
    assert "strict parse error" in proc.stderr


def test_check_non_strict_malformed_still_verdicts(tmp_path):
    path = write(tmp_path, "mixed.jsonl", "{oops\n" + jsonl([ev("x", {"a": 1})] * 4))
    proc = run(["check", path])
    assert proc.returncode == 2
    assert "malformed" in proc.stdout


def test_check_policy_missing_exit_64(tmp_path):
    path = write(tmp_path, "clean.jsonl", jsonl([ev("t", {"n": i}) for i in range(5)]))
    proc = run(["check", path, "--policy", str(tmp_path / "nope.json")])
    assert proc.returncode == 64
    assert "policy error" in proc.stderr


def test_check_policy_invalid_exit_64(tmp_path):
    bad = write(tmp_path, "bad.json", "not json")
    path = write(tmp_path, "clean.jsonl", jsonl([ev("t", {"n": i}) for i in range(5)]))
    proc = run(["check", path, "--policy", bad])
    assert proc.returncode == 64


def test_check_policy_unknown_key_exit_64(tmp_path):
    pol = write(tmp_path, "p.json", json.dumps({"unknown_key": 1}))
    path = write(tmp_path, "clean.jsonl", jsonl([ev("t", {"n": i}) for i in range(5)]))
    proc = run(["check", path, "--policy", pol])
    assert proc.returncode == 64
    assert "unknown policy key" in proc.stderr


def test_check_policy_raises_threshold(tmp_path):
    pol = write(tmp_path, "p.json", json.dumps(
        {"repeat": {"min_repeats": 10}, "cycle": {"min_cycles": 10}}))
    path = write(tmp_path, "loop.jsonl", jsonl([ev("x", {"a": 1})] * 5))
    proc = run(["check", path, "--policy", pol])
    assert proc.returncode == 0


# --- sample command -------------------------------------------------------

def test_sample_stdout_is_jsonl_loop(tmp_path):
    proc = run(["sample", "--kind", "cycle", "--events", "30"])
    assert proc.returncode == 0
    lines = [json.loads(l) for l in proc.stdout.strip().splitlines()]
    assert len(lines) == 30
    assert all("tool" in l for l in lines)


def test_sample_loop_kinds_detected(tmp_path):
    for kind in ("repeat", "cycle", "fuzzy"):
        proc = run(["sample", "--kind", kind, "--events", "80"])
        assert proc.returncode == 0, kind
        out = write(tmp_path, "s.jsonl", proc.stdout)
        proc2 = run(["check", out, "--json"])
        assert proc2.returncode == 2, "%s must be LOOP" % kind
        assert json.loads(proc2.stdout)["verdict"] == "LOOP"


def test_sample_clean_kind_is_ok(tmp_path):
    proc = run(["sample", "--kind", "clean", "--events", "80"])
    out = write(tmp_path, "s.jsonl", proc.stdout)
    proc2 = run(["check", out])
    assert proc2.returncode == 0


def test_sample_output_file_guard(tmp_path):
    target = tmp_path / "out.jsonl"
    target.write_text("existing", encoding="utf-8")
    proc = run(["sample", "-o", str(target)])
    assert proc.returncode == 64
    assert "--force" in proc.stderr
    assert target.read_text(encoding="utf-8") == "existing"


def test_sample_output_file_force(tmp_path):
    target = tmp_path / "out.jsonl"
    target.write_text("existing", encoding="utf-8")
    proc = run(["sample", "-o", str(target), "--force"])
    assert proc.returncode == 0
    assert target.read_text(encoding="utf-8") != "existing"


def test_sample_deterministic():
    a = run(["sample", "--kind", "cycle", "--events", "20", "--seed", "5"]).stdout
    b = run(["sample", "--kind", "cycle", "--events", "20", "--seed", "5"]).stdout
    c = run(["sample", "--kind", "cycle", "--events", "20", "--seed", "6"]).stdout
    assert a == b and a != c


def test_sample_bad_kind_exit_64():
    proc = run(["sample", "--kind", "spiral"])
    assert proc.returncode == 64


def test_sample_bad_events_exit_64():
    proc = run(["sample", "--kind", "clean", "--events", "0"])
    assert proc.returncode == 64


# --- explain, version, usage ---------------------------------------------

def test_explain_exit_zero():
    proc = run(["explain"])
    assert proc.returncode == 0
    assert "exit 0" in proc.stdout and "exit 2" in proc.stdout


def test_version():
    proc = run(["--version"])
    assert proc.returncode == 0
    assert proc.stdout.startswith("gyrescope 1.0.0")


def test_no_subcommand_exit_64():
    proc = run([])
    assert proc.returncode == 64


def test_unknown_subcommand_exit_64_not_2():
    # argparse defaults to exit 2, which collides with LOOP; ours exits 64
    proc = run(["frobnicate"])
    assert proc.returncode == 64


def test_check_unknown_flag_exit_64():
    proc = run(["check", "--frobnicate"])
    assert proc.returncode == 64


def test_console_script_entry(tmp_path):
    # python -m gyrescope and the pyproject script both resolve to cli.run
    import gyrescope.cli as cli
    assert callable(cli.main) and callable(cli.run)


def test_check_output_goes_to_stdout_not_stderr(tmp_path):
    path = write(tmp_path, "clean.jsonl", jsonl([ev("t", {"n": i}) for i in range(5)]))
    proc = run(["check", path])
    assert proc.stdout.strip()
    assert proc.stderr.strip() == ""
