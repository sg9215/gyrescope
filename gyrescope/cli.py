"""Command-line interface for gyrescope.

Exit codes are a contract:
    0  OK     -- no loop signal above thresholds
    1  WARN   -- elevated repetition, below loop thresholds
    2  LOOP   -- a detector found strong loop evidence
   64  usage or configuration error (missing file, invalid policy, ...)
   65  strict-mode parse error (malformed transcript, --strict)

argparse's default error exit code is 2, which would collide with LOOP --
so this parser exits 64 on usage errors (see GyreArgumentParser below).
"""

from __future__ import annotations

import argparse
import pathlib
import sys

from . import __version__
from .events import (MalformedTranscript, TranscriptTooLarge,
                     read_transcript)
from .normalize import NormalizeConfig
from .policy import Policy, PolicyError
from .report import EXIT_CODES, Report, build_report, render
from .detectors import run_detectors
from .sample import KINDS, generate


class GyreArgumentParser(argparse.ArgumentParser):
    """argparse variant that exits 64 (not 2) on usage errors."""

    def error(self, message):  # noqa: D401 - argparse contract
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        raise SystemExit(64)


def _build_parser() -> GyreArgumentParser:
    parser = GyreArgumentParser(
        prog="gyrescope",
        description="Detect stuck loops in AI-agent tool-call transcripts "
                    "(offline, zero dependencies).")
    parser.add_argument("--version", action="version",
                        version="gyrescope %s" % __version__)
    sub = parser.add_subparsers(dest="command", metavar="command")

    p_check = sub.add_parser(
        "check", help="audit a JSONL transcript (use - for stdin)")
    p_check.add_argument("transcript", help="path to JSONL transcript, or -")
    p_check.add_argument("-p", "--policy", help="policy JSON file")
    p_check.add_argument("--json", action="store_true",
                         help="machine-readable JSON report on stdout")
    p_check.add_argument("--strict", action="store_true",
                         help="fail on the first malformed line (exit 65)")

    p_sample = sub.add_parser(
        "sample", help="generate a deterministic synthetic transcript")
    p_sample.add_argument("--kind", choices=KINDS, default="cycle",
                          help="transcript kind (default: cycle)")
    p_sample.add_argument("--events", type=int, default=60,
                          help="number of events (default: 60)")
    p_sample.add_argument("--seed", type=int, default=7, help="RNG seed")
    p_sample.add_argument("-o", "--output", help="write JSONL here instead "
                                                 "of stdout")
    p_sample.add_argument("--force", action="store_true",
                          help="allow overwriting an existing output file")

    sub.add_parser("explain", help="explain verdicts and exit codes")
    return parser


def _cmd_check(args) -> int:
    try:
        policy = Policy() if not args.policy else None
        if args.policy:
            from .policy import load as load_policy
            policy = load_policy(args.policy)
    except PolicyError as exc:
        sys.stderr.write("gyrescope: policy error: %s\n" % exc)
        return 64

    try:
        events, stats = read_transcript(args.transcript, policy,
                                        strict=args.strict)
    except MalformedTranscript as exc:
        sys.stderr.write("gyrescope: strict parse error: %s\n" % exc)
        return 65
    except TranscriptTooLarge as exc:
        sys.stderr.write("gyrescope: %s\n" % exc)
        return 64
    except OSError as exc:
        sys.stderr.write("gyrescope: %s\n" % exc)
        return 64

    cfg = NormalizeConfig(
        ignore_fields=policy.normalize["ignore_fields"],
        float_precision=policy.normalize["float_precision"],
        max_depth=policy.normalize["max_depth"],
    )
    hits, warns, notes = run_detectors(events, cfg, policy)
    input_name = "<stdin>" if args.transcript == "-" else str(args.transcript)
    report = build_report(events, stats, hits, warns, notes, policy,
                          input_name=input_name,
                          policy_source=policy.source)
    render(report, as_json=args.json)
    return report.exit_code


def _cmd_sample(args) -> int:
    try:
        text = generate(args.kind, args.events, args.seed)
    except ValueError as exc:
        sys.stderr.write("gyrescope: %s\n" % exc)
        return 64
    if args.output:
        out = pathlib.Path(args.output)
        if out.exists() and not args.force:
            sys.stderr.write(
                "gyrescope: %s exists; pass --force to overwrite "
                "(refusing to clobber files without consent)\n" % out)
            return 64
        try:
            out.write_text(text, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write("gyrescope: cannot write %s: %s\n"
                             % (out, exc.strerror or exc))
            return 64
        sys.stdout.write("wrote %d events to %s\n"
                         % (args.events, out))
    else:
        sys.stdout.write(text)
    return 0


def _cmd_explain() -> int:
    sys.stdout.write(
        "gyrescope verdicts and exit codes\n"
        "\n"
        "  OK    (exit 0)  no loop signal above policy thresholds\n"
        "  WARN  (exit 1)  elevated repetition, below loop thresholds\n"
        "  LOOP  (exit 2)  a detector found strong loop evidence\n"
        "  exit 64          usage/configuration error\n"
        "  exit 65          strict-mode parse error (--strict)\n"
        "\n"
        "detectors\n"
        "  repeat   same tool + same canonical args, >= min_repeats in a window\n"
        "  cycle    strict A,B,A,B,... periodicity of the transcript tail\n"
        "  fuzzy    same tool with highly overlapping argument tokens\n"
        "  progress optional per-event state marker stops changing\n"
        "\n"
        "exit codes are designed so CI can gate on them: LOOP fails a job,\n"
        "WARN surfaces in output without failing (unless you choose --strict\n"
        "pipelines that treat 1 as failure).\n")
    return 0


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "sample":
        return _cmd_sample(args)
    if args.command == "explain":
        return _cmd_explain()
    parser.print_help(sys.stderr)
    return 64


def run() -> None:  # console-script entry point
    try:
        sys.exit(main())
    except BrokenPipeError:  # pragma: no cover - e.g. | head
        try:
            sys.stdout.close()
        finally:
            sys.exit(0)


if __name__ == "__main__":
    run()
