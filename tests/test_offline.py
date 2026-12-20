"""Offline enforcement: prove the engine cannot touch the network,
spawn processes, execute dynamic code, or import third-party modules.

These tests scan the shipped source (AST-level) and sandbox the runtime.
"""

import ast
import io
import json
import pathlib
import socket

import pytest

import gyrescope
from gyrescope import analyze

PKG_ROOT = pathlib.Path(gyrescope.__file__).resolve().parent

# Modules the engine is allowed to import.  Anything else is a supply-chain
# regression and must fail the suite.
ALLOWED_MODULES = {
    "gyrescope", "__future__", "json", "hashlib", "unicodedata",
    "dataclasses", "collections", "argparse", "sys", "io", "pathlib",
    "typing", "random", "os", "time", "math",
}
BANNED_MODULES = {"socket", "subprocess", "urllib", "http", "requests",
                  "ftplib", "telnetlib", "smtplib", "asyncio", "ssl",
                  "ctypes", "pickle", "shelve", "multiprocessing",
                  "importlib", "runpy", "compileall"}
BANNED_CALLS = {"eval", "exec", "compile", "__import__", "open_url",
                "system", "popen", "spawn", "fork"}


def package_sources():
    return sorted(PKG_ROOT.glob("*.py"))


def test_package_has_zero_third_party_imports():
    for path in package_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root in ALLOWED_MODULES, \
                        "%s imports %r (not in allowlist)" % (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                root = "gyrescope" if node.level > 0 else \
                    (node.module or "").split(".")[0]
                assert root in ALLOWED_MODULES, \
                    "%s imports from %r (not in allowlist)" % (path.name, node.module)


def test_package_never_imports_network_or_exec_modules():
    for path in package_sources():
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in BANNED_MODULES, \
                        "%s imports banned module %r" % (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                root = "gyrescope" if node.level > 0 else \
                    (node.module or "").split(".")[0]
                assert root not in BANNED_MODULES, \
                    "%s imports banned module %r" % (path.name, node.module)


def test_no_dynamic_execution_calls():
    for path in package_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in BANNED_CALLS, \
                    "%s calls banned function %r" % (path.name, node.func.id)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in BANNED_CALLS, \
                    "%s calls banned method %r" % (path.name, node.func.attr)


def test_no_shell_true_anywhere():
    for path in package_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                raise AssertionError("%s uses shell=" % path.name)


def test_engine_runs_with_socket_sabotaged():
    class Boom(socket.socket):
        def __init__(self, *a, **k):
            raise AssertionError("network socket created during analysis")

    real = socket.socket
    socket.socket = Boom
    real_create = socket.create_connection
    socket.create_connection = Boom
    try:
        events = [{"tool": "t%d" % (i % 5), "args": {"n": i}}
                  for i in range(50)]
        events += [{"tool": "loop", "args": {"x": 1}}] * 4
        report = analyze(events)
        assert report.verdict == "LOOP"
    finally:
        socket.socket = real
        socket.create_connection = real_create


def test_engine_runs_with_dns_sabotaged(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("DNS resolution attempted during analysis")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    events = [{"tool": "t", "args": {"n": i}} for i in range(20)]
    assert analyze(events).verdict == "OK"


def test_engine_is_read_only(tmp_path, monkeypatch):
    # the write-guard is the tripwire: any write-mode open raises
    (tmp_path / "t.jsonl").write_text("\n".join(
        json.dumps({"tool": "a", "args": {"n": i}}) for i in range(30)),
        encoding="utf-8")

    before = sorted(p.name for p in tmp_path.iterdir())
    opened = []

    real_open = io.open

    def tracking_open(file, mode="r", *args, **kwargs):
        opened.append((str(file), mode))
        if any(m in mode for m in ("w", "a", "x", "+")):
            raise AssertionError("engine attempted a write: open(%r, %r)"
                                 % (file, mode))
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(io, "open", tracking_open)  # cover all routing paths
    import builtins
    monkeypatch.setattr(builtins, "open", tracking_open)

    # exercise the real file-reading path under the write guard
    from gyrescope.policy import Policy
    events_loaded, stats = gyrescope.read_transcript(
        str(tmp_path / "t.jsonl"), Policy())
    assert stats.parsed == 30
    report = analyze([{"tool": e.tool, "args": e.args}
                      for e in events_loaded],
                     input_name=str(tmp_path / "t.jsonl"))
    assert report.verdict == "OK"
    # any opens that happened were read-only (writes would have raised),
    # and nothing new appeared on disk
    for path, mode in opened:
        assert not any(m in mode for m in ("w", "a", "x", "+")), \
            "write-mode open recorded: %r %r" % (path, mode)
    after = sorted(p.name for p in tmp_path.iterdir())
    assert before == after


def test_analyze_rejects_non_dict_events():
    with pytest.raises(TypeError):
        analyze(["not a dict"])
    with pytest.raises(TypeError):
        analyze([None])


def test_public_api_surface_is_stable():
    for name in ("analyze", "Policy", "PolicyError", "read_transcript",
                 "NormalizeConfig", "Report", "EXIT_CODES", "__version__"):
        assert hasattr(gyrescope, name), "missing public API: %s" % name
