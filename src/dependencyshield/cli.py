"""Command-line interface.

    dependencyshield scan [PATH ...] [--venv DIR] [--offline] [--html FILE] [--json FILE] [--fail-on LEVEL]
    dependencyshield sample [--html FILE]
    dependencyshield web [--port 5000]
    dependencyshield cache clear

Exit codes: 0 = finished (nothing at or above --fail-on), 1 = findings at or
above --fail-on, 2 = the scan could not run.
"""

from __future__ import annotations

import argparse
import os
import sys
import textwrap
from pathlib import Path

from . import __version__
from .cache import JsonCache
from .models import Priority, ScanResult
from .parser import ParseError
from .report import render_html, to_json
from .scanner import ScanError, ScanOptions, scan_paths

# --------------------------------------------------------------------------- #
# Terminal colours (disabled when output is not a terminal or NO_COLOR is set)
# --------------------------------------------------------------------------- #

_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if _COLOR and os.name == "nt":
    os.system("")  # enables ANSI colours in the Windows console
_CODES = {"Critical": "1;31", "High": "31", "Medium": "33", "Low": "37", "ok": "32", "dim": "2", "bold": "1"}


def paint(text: str, style: str) -> str:
    return f"\033[{_CODES[style]}m{text}\033[0m" if _COLOR and style in _CODES else text


def print_report(result: ScanResult, details: int = 5) -> None:
    s = result.stats
    out = []
    out.append("")
    out.append(paint(f"DependencyShield {__version__}", "bold") + paint(f"  ·  {result.project_name}  ·  {result.scanned_at}", "dim"))
    out.append(paint(f"Sources: {', '.join(result.sources) or '-'}   Mode: {result.mode}", "dim"))
    out.append("")
    out.append(
        f"  Dependencies scanned {paint(str(s['dependencies']), 'bold')} ({s['direct']} direct, {s['transitive']} transitive)"
        f"   Vulnerable {paint(str(s['vulnerable_packages']), 'Medium')}"
        f"   High priority {paint(str(s['high_priority']), 'High')}"
        f"   Fix available {paint(str(s['fix_available']), 'ok')}"
        f"   Exploited {paint(str(s['exploited']), 'Critical')}"
    )
    out.append("")

    if not result.summaries:
        out.append(paint("  ✔ No known vulnerabilities found.", "ok"))
    else:
        header = f"  {'PACKAGE':<24}{'VERSION':<12}{'TYPE':<12}{'USE':<6}{'ISSUES':<8}{'PRIORITY':<10}{'SCORE':>5}  FIX"
        out.append(paint(header, "dim"))
        for row in result.summaries:
            kind = "Direct" if row.direct else f"Trans.(d{row.depth})"
            use = "Prod" if row.usage.value == "production" else "Dev"
            name = row.name + (" [KEV]" if row.exploited else "")
            out.append(
                f"  {name:<24}{str(row.version):<12}{kind:<12}{use:<6}{len(row.findings):<8}"
                f"{paint(f'{row.priority.value:<10}', row.priority.value)}{row.score:>5}  {row.fix_version or '-'}"
            )

        wrap = lambda text, indent: textwrap.fill(text, width=100, initial_indent=indent, subsequent_indent=indent)
        for row in result.summaries[:details]:
            top = row.findings[0]
            out.append("")
            out.append(paint(f"▶ {row.name} {row.version}", "bold") + "  " + paint(f"{row.priority.value} ({row.score}/100)", row.priority.value))
            for f in row.findings:
                cves = ", ".join(f.vulnerability.cve_ids)
                out.append(wrap(f"{f.vulnerability.id}{f' ({cves})' if cves else ''}: {f.vulnerability.summary}", "    "))
            out.append(paint("    Why:", "dim"))
            for reason in top.reasons:
                out.append(wrap(reason, "      - "))
            if row.paths:
                out.append(paint("    Path: ", "dim") + " → ".join([result.project_name] + row.paths[0]))
            out.append(wrap("Action: " + row.recommendation, "    "))
        if len(result.summaries) > details:
            out.append(paint(f"\n  ... {len(result.summaries) - details} more package(s). Use --details N or --html for the full report.", "dim"))

    if result.warnings:
        out.append("")
        out.append(paint(f"Notes ({len(result.warnings)}):", "dim"))
        for w in result.warnings[:12]:
            out.append(paint(wrap(w, "  - "), "dim"))
        if len(result.warnings) > 12:
            out.append(paint(f"  ... and {len(result.warnings) - 12} more (see --json output)", "dim"))
    out.append("")
    print("\n".join(out))


def _write_outputs(result: ScanResult, args) -> None:
    if getattr(args, "json", None):
        Path(args.json).write_text(to_json(result), encoding="utf-8")
        print(paint(f"JSON report written to {args.json}", "ok"))
    if getattr(args, "html", None):
        Path(args.html).write_text(render_html(result, standalone=True), encoding="utf-8")
        print(paint(f"HTML report written to {args.html}", "ok"))


def _exit_code(result: ScanResult, fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = Priority(fail_on.title()).rank
    return 1 if any(s.priority.rank >= threshold for s in result.summaries) else 0


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def cmd_scan(args) -> int:
    paths = args.paths or ([] if args.venv else ["."])
    options = ScanOptions(
        mode="environment" if args.venv else args.mode,
        python=args.venv,
        offline=args.offline,
        use_cache=not args.no_cache,
        include_dev=not args.prod_only,
    )
    if options.mode == "environment" and not options.python:
        options.python = sys.executable
    try:
        result = scan_paths(paths, options, project_name=args.name)
    except (ScanError, ParseError, FileNotFoundError, RuntimeError) as exc:
        print(paint(f"Error: {exc}", "Critical"), file=sys.stderr)
        return 2
    if args.format == "json" and not args.json:
        print(to_json(result))
    else:
        print_report(result, details=args.details)
    _write_outputs(result, args)
    return _exit_code(result, args.fail_on)


def cmd_sample(args) -> int:
    from .sample import run_sample_scan

    result = run_sample_scan()
    print_report(result, details=args.details)
    _write_outputs(result, args)
    return 0


def cmd_web(args) -> int:
    from .web.app import run

    run(host=args.host, port=args.port, debug=args.debug)
    return 0


def cmd_cache(args) -> int:
    cache = JsonCache()
    if args.action == "clear":
        print(f"Removed {cache.clear()} cached file(s) from {cache.directory}")
    else:
        print(cache.directory)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dependencyshield",
        description="Context-aware dependency vulnerability analyzer for Python projects.",
    )
    parser.add_argument("--version", action="version", version=f"DependencyShield {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a project folder or dependency files")
    scan.add_argument("paths", nargs="*", help="project folder, requirements*.txt or pyproject.toml (default: current folder)")
    scan.add_argument("--venv", help="virtual environment (or python.exe) to read installed packages from - most accurate")
    scan.add_argument("--mode", choices=["pypi", "environment"], default="pypi",
                      help="how to find transitive dependencies when --venv is not given (default: pypi)")
    scan.add_argument("--name", help="project name shown in the report")
    scan.add_argument("--offline", action="store_true", help="use cached data only (run one online scan first)")
    scan.add_argument("--no-cache", action="store_true", help="do not read or write the local cache")
    scan.add_argument("--prod-only", action="store_true", help="ignore development dependencies")
    scan.add_argument("--html", metavar="FILE", help="write a standalone HTML report")
    scan.add_argument("--json", metavar="FILE", help="write the full result as JSON")
    scan.add_argument("--format", choices=["table", "json"], default="table", help="terminal output format")
    scan.add_argument("--details", type=int, default=5, metavar="N", help="explain the top N packages (default 5)")
    scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                      help="exit with code 1 if any package has this priority or higher (for CI)")
    scan.set_defaults(func=cmd_scan)

    sample = sub.add_parser("sample", help="run on built-in hypothetical data (no internet needed)")
    sample.add_argument("--html", metavar="FILE")
    sample.add_argument("--json", metavar="FILE")
    sample.add_argument("--details", type=int, default=5)
    sample.set_defaults(func=cmd_sample)

    web = sub.add_parser("web", help="start the web dashboard")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=5000)
    web.add_argument("--debug", action="store_true")
    web.set_defaults(func=cmd_web)

    cache = sub.add_parser("cache", help="show or clear the local cache")
    cache.add_argument("action", choices=["path", "clear"], nargs="?", default="path")
    cache.set_defaults(func=cmd_cache)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
