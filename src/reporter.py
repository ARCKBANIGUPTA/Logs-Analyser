"""Present results: terminal report, CSV of entries, JSON summary.

Log text can be written by an attacker (an SSH username, for example), so it
is cleaned before it reaches a terminal or a spreadsheet.
"""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from analyzer import format_time
from parser import LogEntry

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
WIDTH = 60
# Control characters can move the cursor or recolour a terminal.
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# A spreadsheet treats a cell starting with one of these as a formula.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
CSV_FIELDS = ("line_number", "timestamp", "hostname", "process", "pid",
              "severity", "severity_source", "category", "message")


def clean(text: str, limit: int = 90) -> str:
    """Make log text safe and short enough to print."""
    text = CONTROL_CHARS.sub(" ", text)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def format_report(summary: Dict[str, Any], source: str) -> str:
    """Return the terminal report as one string."""
    lines = [
        " LINUX LOG ANALYZER ".center(WIDTH, "="),
        f"Source: {source}",
        f"Total Entries: {summary['total_entries']}"
        f" (malformed: {summary['malformed_entries']})",
        "", "Severity Summary:",
    ]
    lines += [f"  {name}: {count}"
              for name, count in summary["severity"].items()]
    lines += ["", "Category Summary:"]
    lines += [f"  {name}: {count}"
              for name, count in summary["category"].items()]

    lines += ["", f"Failed Authentication Events: {summary['failed_logins']}"]
    lines += [f"  from {clean(ip)}: {count}"
              for ip, count in summary["failed_login_sources"].items()]

    lines += ["", "Top Recurring Errors and Warnings:"]
    lines += [
        f"  {rank}. [{issue['severity']}] "
        f"{clean(issue['process'] + ': ' + issue['message'])}"
        f" - {issue['count']} occurrences"
        for rank, issue in enumerate(summary["recurring_issues"], start=1)
    ] or ["  None"]

    lines += ["", "Important Events (latest errors):"]
    lines += [
        f"  {event['time']}  "
        f"{clean(event['process'] + ': ' + event['message'])}"
        for event in summary["important_events"]
    ] or ["  None"]

    lines.append("=" * WIDTH)
    return "\n".join(lines)


def safe_cell(value: Any) -> Any:
    """Prefix a quote to text a spreadsheet would run as a formula."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def _report_path(directory: Path, name: str, extension: str) -> Path:
    """Return a timestamped path, creating the folder if needed."""
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return directory / f"{name}-{stamp}.{extension}"


def export_csv(entries: List[LogEntry],
               directory: Path = REPORTS_DIR) -> Path:
    """Write every classified entry to a CSV file and return its path."""
    path = _report_path(directory, "entries", "csv")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for entry in entries:
            row = {field: getattr(entry, field) for field in CSV_FIELDS}
            row["timestamp"] = format_time(entry)
            writer.writerow({k: safe_cell(v) for k, v in row.items()})
    return path


def export_json(summary: Dict[str, Any],
                directory: Path = REPORTS_DIR) -> Path:
    """Write the analysis summary to a JSON file and return its path."""
    path = _report_path(directory, "summary", "json")
    with path.open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")
    return path
