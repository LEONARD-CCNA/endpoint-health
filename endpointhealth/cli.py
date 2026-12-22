"""Command line: endpoint-health check | fleet | compare"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from . import __version__
from .checks import FAIL, RANK, WARN, ThresholdError, changes, evaluate, load_thresholds
from .facts import parse_iso
from .report import Host, read_facts, to_csv, to_html, to_json, to_text


def collect_here() -> dict:
    if sys.platform == "win32":
        from . import windows
        return windows.collect()
    if sys.platform.startswith("linux"):
        from . import linux
        return linux.collect()
    raise RuntimeError(f"{sys.platform} isn't supported yet; endpoint-health runs on Windows and Linux")


def _write(path: str, text: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text, encoding="utf-8")


def _exit_code(hosts: list[Host], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    limit = RANK[FAIL if fail_on == "fail" else WARN]
    return 2 if any(RANK[h.overall] >= limit for h in hosts) else 0


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name) or "host"


def cmd_check(args) -> int:
    thresholds = load_thresholds(args.thresholds)
    facts = collect_here()
    host = Host(facts, evaluate(facts, thresholds))
    if args.json:
        _write(args.json, to_json(host))
    if args.save_to:
        _write(os.path.join(args.save_to, _safe_name(host.name) + ".json"), to_json(host))
    if args.html:
        _write(args.html, to_html([host]))
    if not args.quiet:
        colour = sys.stdout.isatty() and not args.no_colour and os.environ.get("NO_COLOR") is None
        sys.stdout.write(to_text(host, colour=colour, show_passed=args.all))
    return _exit_code([host], args.fail_on)


def _report_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(p.glob("*.json")))
        else:
            files.append(p)
    return files


def cmd_fleet(args) -> int:
    thresholds = load_thresholds(args.thresholds)
    now = parse_iso(args.now) if args.now else None
    if args.now and now is None:
        raise ValueError(f"--now: can't read {args.now!r} as a date")
    files = _report_files(args.reports)
    if not files:
        raise ValueError("no report files found")
    hosts, latest = [], {}
    for path in files:
        try:
            facts = read_facts(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"skipping {path}: {exc}", file=sys.stderr)
            continue
        host = Host(facts, evaluate(facts, thresholds, now), source=path.name)
        # If a machine reported more than once, keep its newest report.
        key = host.name.lower()
        when = parse_iso(facts["host"].get("collected_at"))
        if key in latest and (when is None or when <= latest[key][0]):
            continue
        latest[key] = (when, host)
    hosts = [h for _, h in latest.values()]
    if not hosts:
        raise ValueError("none of the files were endpoint-health reports")
    if args.html:
        _write(args.html, to_html(hosts, title=args.title))
    if args.csv:
        _write(args.csv, to_csv(hosts))
    if not args.quiet:
        for h in sorted(hosts, key=lambda h: (-RANK[h.overall], h.name.lower())):
            c = h.counts
            print(f"{h.name:<24} {h.overall:<5} {c[FAIL]} fail, {c[WARN]} warn")
    return _exit_code(hosts, args.fail_on)


def cmd_compare(args) -> int:
    thresholds = load_thresholds(args.thresholds)
    sides = []
    for path in (args.before, args.after):
        facts = read_facts(Path(path).read_text(encoding="utf-8"))
        # Each report is judged as of the day it was made, so an old one isn't marked down for being old.
        when = parse_iso(facts["host"].get("collected_at"))
        sides.append((Host(facts, evaluate(facts, thresholds, when), source=path), when))
    (old, old_when), (new, new_when) = sides
    if old.name.lower() != new.name.lower():
        raise ValueError(f"these reports are from different machines ({old.name} and {new.name})")
    c = changes(old.results, new.results)
    days = f"{old_when:%d %b %Y} to {new_when:%d %b %Y}" if old_when and new_when else "two reports"
    print(f"{new.name}, {days}: {len(c['worse'])} new or worse, {len(c['better'])} fixed or better, "
          f"{len(c['still'])} still to fix.")
    for heading, key in (("New or worse", "worse"), ("Fixed or better", "better"), ("Still to fix", "still")):
        if c[key]:
            print(f"\n{heading}")
            for r in sorted(c[key], key=lambda r: (-RANK[r.status], r.area)):
                print(f"  {r.status.upper():<5} {r.area}: {r.title}. {r.detail}")
    if args.fail_on:
        limit = RANK[FAIL if args.fail_on == "fail" else WARN]
        return 2 if any(RANK[r.status] >= limit for r in c["worse"]) else 0
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="endpoint-health",
        description="Check a Windows or Linux machine's health and security, and report what needs fixing.",
    )
    parser.add_argument("--version", action="version", version=f"endpoint-health {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--thresholds", metavar="FILE", help="TOML file that changes the limits")
    common.add_argument("--fail-on", choices=["warn", "fail"], help="exit with status 2 at this level or worse")
    common.add_argument("--html", metavar="FILE", help="write an HTML report")
    common.add_argument("-q", "--quiet", action="store_true", help="don't print to the terminal")

    check = sub.add_parser("check", parents=[common], help="check this machine")
    check.add_argument("--json", metavar="FILE", help="save the report as JSON")
    check.add_argument("--save-to", metavar="DIR", help="save the JSON report as DIR/<hostname>.json")
    check.add_argument("--all", action="store_true", help="also list the checks that passed")
    check.add_argument("--no-colour", "--no-color", action="store_true", help="plain text output")
    check.set_defaults(func=cmd_check)

    fleet = sub.add_parser("fleet", parents=[common], help="combine saved JSON reports from many machines")
    fleet.add_argument("reports", nargs="+", help="JSON report files, or folders of them")
    fleet.add_argument("--csv", metavar="FILE", help="write one row per machine as CSV")
    fleet.add_argument("--title", help="heading for the HTML report")
    fleet.add_argument("--now", metavar="TIME", help="evaluate as if it were this time (for repeatable reports)")
    fleet.set_defaults(func=cmd_fleet)

    compare = sub.add_parser("compare", help="show what changed between two saved reports from one machine")
    compare.add_argument("before", help="the earlier JSON report")
    compare.add_argument("after", help="the later JSON report")
    compare.add_argument("--thresholds", metavar="FILE", help="TOML file that changes the limits")
    compare.add_argument("--fail-on", choices=["warn", "fail"], help="exit with status 2 if something got this bad")
    compare.set_defaults(func=cmd_compare)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ThresholdError, ValueError, RuntimeError, OSError) as exc:
        print(f"endpoint-health: {exc}", file=sys.stderr)
        return 1
