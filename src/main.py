"""Command-line entry point of the Linux Log Analyzer."""

from __future__ import annotations

import argparse
import sys
from datetime import date, datetime
from typing import List, Optional

from analyzer import SEVERITIES, analyze
from classifier import classify
from parser import LogEntry, parse_journal_lines, parse_lines
from reader import LogReadError, read_journal, read_lines
from reporter import export_csv, export_json, format_report


def parse_date(text: str) -> date:
    """argparse type for a YYYY-MM-DD date."""
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid date {text!r}, expected YYYY-MM-DD") from None


def positive_int(text: str) -> int:
    """argparse type for a whole number above zero."""
    if not text.isdigit() or int(text) == 0:
        raise argparse.ArgumentTypeError(f"expected a number above 0: {text!r}")
    return int(text)


def build_argument_parser() -> argparse.ArgumentParser:
    """Define the command-line options."""
    cli = argparse.ArgumentParser(
        description="Analyze Linux system logs.")
    source = cli.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", help="log file to analyze")
    source.add_argument("--journal", action="store_true",
                        help="read the systemd journal (Linux only)")
    cli.add_argument("--lines", type=positive_int, default=1000,
                     help="journal entries to read (default: 1000)")
    cli.add_argument("--severity", type=str.upper, choices=SEVERITIES,
                     help="only this severity")
    cli.add_argument("--service", help="only this process or service")
    cli.add_argument("--since", type=parse_date, help="from YYYY-MM-DD")
    cli.add_argument("--until", type=parse_date,
                     help="up to and including YYYY-MM-DD")
    cli.add_argument("--export", action="append", choices=("csv", "json"),
                     help="save a report in reports/ (may be repeated)")
    return cli


def matches_service(entry: LogEntry, service: str) -> bool:
    """True for the service's own lines and systemd lines about its unit."""
    wanted = service.lower()
    if wanted.endswith(".service"):
        wanted = wanted[:-len(".service")]
    return ((entry.process or "").lower() == wanted
            or f"{wanted}.service" in entry.message.lower())


def filter_entries(entries: List[LogEntry],
                   args: argparse.Namespace) -> List[LogEntry]:
    """Apply the --severity, --service, --since and --until options."""
    if args.severity:
        entries = [e for e in entries if e.severity == args.severity]
    if args.service:
        entries = [e for e in entries if matches_service(e, args.service)]
    if args.since:
        entries = [e for e in entries
                   if e.timestamp and e.timestamp.date() >= args.since]
    if args.until:
        entries = [e for e in entries
                   if e.timestamp and e.timestamp.date() <= args.until]
    return entries


def load_entries(args: argparse.Namespace) -> List[LogEntry]:
    """Read, parse and classify the chosen source."""
    if args.journal:
        entries = parse_journal_lines(read_journal(args.lines))
    else:
        entries = parse_lines(read_lines(args.file))
    return [classify(entry) for entry in entries]


def main(argv: Optional[List[str]] = None) -> int:
    """Run the analyzer and return the process exit status."""
    args = build_argument_parser().parse_args(argv)
    source = "systemd journal" if args.journal else args.file

    try:
        entries = load_entries(args)
        if not entries:
            print(f"No log entries in {source}: it is empty.")
            return 0

        entries = filter_entries(entries, args)
        if not entries:
            print("No entries match the filters.")
            return 0

        summary = analyze(entries)
        print(format_report(summary, source))

        for kind in args.export or []:
            path = (export_csv(entries) if kind == "csv"
                    else export_json(summary))
            print(f"Saved {kind.upper()} report: {path}")
    except LogReadError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Error: could not write the report: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
