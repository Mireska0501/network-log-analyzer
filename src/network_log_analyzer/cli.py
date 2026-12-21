"""Command-line interface."""

import argparse
import sys
from pathlib import Path

from .analysis import analyse_auth_events, analyse_firewall_events
from .generator import generate_auth_log, generate_firewall_log
from .models import (
    BRUTE_FORCE_FAILED_THRESHOLD,
    BRUTE_FORCE_WINDOW_MINUTES,
    DENIED_COUNT_THRESHOLD,
    SCAN_DISTINCT_PORTS_THRESHOLD,
    SCAN_WINDOW_MINUTES,
)
from .parser import detect_log_type, parse_auth_log, parse_firewall_log
from .reporters import to_json, to_markdown, to_text


def _render(result, fmt: str) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "markdown":
        return to_markdown(result)
    return to_text(result)


def cmd_analyze(args) -> int:
    path = Path(args.logfile)
    if not path.exists():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    log_type = args.type
    if log_type == "auto":
        log_type = detect_log_type(text)
    if log_type == "auth":
        parsed = parse_auth_log(text)
        result = analyse_auth_events(
            parsed.events,
            failed_threshold=args.failed_threshold,
            window_minutes=args.window_minutes,
            bad_lines=len(parsed.bad_lines),
        )
    elif log_type == "firewall":
        parsed = parse_firewall_log(text)
        result = analyse_firewall_events(
            parsed.events,
            scan_ports_threshold=args.scan_ports,
            scan_window_minutes=args.window_minutes,
            denied_threshold=args.denied_threshold,
            bad_lines=len(parsed.bad_lines),
        )
    else:
        print("error: could not detect log type; use --type auth|firewall",
              file=sys.stderr)
        return 2
    output = _render(result, args.format)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(output)
    if parsed.bad_lines:
        print(f"Note: {len(parsed.bad_lines)} bad line(s) — see JSON output for details.",
              file=sys.stderr)
    return 0


def cmd_generate(args) -> int:
    auth = generate_auth_log(seed=args.seed)
    fw = generate_firewall_log(seed=args.seed)
    outdir = Path(args.output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "sample_auth.log").write_text(auth, encoding="utf-8")
    (outdir / "sample_firewall.log").write_text(fw, encoding="utf-8")
    print(f"Wrote {outdir / 'sample_auth.log'}")
    print(f"Wrote {outdir / 'sample_firewall.log'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network-log-analyzer",
        description="Analyse SSH auth logs and firewall logs for brute-force "
                    "and scan patterns (rule-based, synthetic-data friendly).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyse a log file")
    p_analyze.add_argument("logfile", help="Path to the log file")
    p_analyze.add_argument("--type", choices=["auto", "auth", "firewall"],
                           default="auto", help="Log type (default: auto-detect)")
    p_analyze.add_argument("--window-minutes", type=int,
                           default=BRUTE_FORCE_WINDOW_MINUTES,
                           help="Sliding window in minutes (default: 10)")
    p_analyze.add_argument("--failed-threshold", type=int,
                           default=BRUTE_FORCE_FAILED_THRESHOLD,
                           help="Failed logins that flag brute force (default: 5)")
    p_analyze.add_argument("--scan-ports", type=int,
                           default=SCAN_DISTINCT_PORTS_THRESHOLD,
                           help="Distinct ports that flag a scan (default: 10)")
    p_analyze.add_argument("--denied-threshold", type=int,
                           default=DENIED_COUNT_THRESHOLD,
                           help="Denied connections that flag an IP (default: 20)")
    p_analyze.add_argument("--format", choices=["text", "markdown", "json"],
                           default="text", help="Report format (default: text)")
    p_analyze.add_argument("--output", help="Write report to this file")
    p_analyze.set_defaults(func=cmd_analyze)

    p_gen = sub.add_parser("generate", help="Generate synthetic sample logs")
    p_gen.add_argument("--output-dir", default="data",
                       help="Directory to write sample logs into (default: data)")
    p_gen.add_argument("--seed", type=int, default=42, help="Random seed")
    p_gen.set_defaults(func=cmd_generate)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
