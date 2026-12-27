"""Turn raw log lines into structured LogEntry objects."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, Iterator, Optional

# "Dec 26 08:14:47 web01 sshd[1310]: ..." (macOS and older Ubuntu).
# A single-digit day is padded with a space: "Dec  6".
TRADITIONAL_LINE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) "
    r"(?P<host>[^\s-]\S*) "
    r"(?P<rest>.+)$"
)

# "2026-12-26T11:00:01.123456+05:30 web02 sshd[2201]: ..." (Ubuntu 24.04).
ISO_LINE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) "
    r"(?P<rest>.+)$"
)

# The part after the hostname: "process[pid]: message". The PID is optional,
# and macOS launchd may add a label in brackets before the colon.
PROCESS_TAG = re.compile(
    r"^(?P<process>[\w./@()-]+?)"
    r"(?:\[(?P<pid>\d+)\])?"
    r"(?: \([^)]*\))?"
    r":(?:\s+(?P<message>.*))?$"
)


@dataclass
class LogEntry:
    """One log event. Fields stay None when the line does not provide them."""

    line_number: int
    raw: str
    message: str
    timestamp: Optional[datetime] = None
    hostname: Optional[str] = None
    process: Optional[str] = None
    pid: Optional[int] = None
    parsed: bool = False
    # Filled in later by classifier.py.
    severity: str = "UNKNOWN"
    severity_source: str = "none"  # "explicit", "inferred" or "none"
    category: str = "Unknown"


def parse_traditional_timestamp(text: str, now: datetime) -> Optional[datetime]:
    """Parse "Dec 26 08:14:47", which has no year.

    The current year is assumed unless that would put the entry in the
    future, as happens when December logs are read in January.
    """
    for year in (now.year, now.year - 1):
        try:
            stamp = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:  # e.g. Feb 29 in a year that does not have one
            continue
        if stamp <= now + timedelta(days=1):
            return stamp
    return None


def parse_iso_timestamp(text: str) -> Optional[datetime]:
    """Parse an ISO 8601 timestamp, keeping the clock time written in the log.

    The UTC offset is dropped so these can be compared with traditional
    timestamps, which have none.
    """
    # Python 3.9 does not understand "Z" or an offset without a colon.
    text = re.sub(r"Z$", "+00:00", text)
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        return datetime.fromisoformat(text).replace(tzinfo=None)
    except ValueError:
        return None


def parse_line(line: str, line_number: int,
               now: Optional[datetime] = None) -> LogEntry:
    """Parse one line. Unrecognized lines come back with parsed=False."""
    now = now or datetime.now()
    unparsed = LogEntry(line_number=line_number, raw=line, message=line.strip())

    match = TRADITIONAL_LINE.match(line)
    if match:
        timestamp = parse_traditional_timestamp(match["timestamp"], now)
    else:
        match = ISO_LINE.match(line)
        if not match:
            return unparsed
        timestamp = parse_iso_timestamp(match["timestamp"])

    if timestamp is None:  # right shape, impossible date such as "Dec 45"
        return unparsed

    entry = LogEntry(
        line_number=line_number,
        raw=line,
        message=match["rest"],
        timestamp=timestamp,
        hostname=match["host"],
        parsed=True,
    )
    tag = PROCESS_TAG.match(match["rest"])
    if tag:
        entry.process = tag["process"]
        entry.pid = int(tag["pid"]) if tag["pid"] else None
        entry.message = tag["message"] or ""
    return entry


def parse_lines(lines: Iterable[str],
                now: Optional[datetime] = None) -> Iterator[LogEntry]:
    """Parse many lines, joining indented lines to the entry above them.

    Blank lines are skipped. An entry is held back until the next one starts,
    because until then it may still receive continuation lines.
    """
    now = now or datetime.now()
    pending: Optional[LogEntry] = None

    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        is_continuation = line[0] in " \t"
        if is_continuation and pending and pending.parsed:
            pending.raw += "\n" + line
            pending.message += " " + line.strip()
            continue
        if pending:
            yield pending
        pending = parse_line(line, line_number, now)

    if pending:
        yield pending


# journald PRIORITY is the syslog level: 0 (emergency) to 7 (debug).
PRIORITY_SEVERITY = {
    "0": "ERROR", "1": "ERROR", "2": "ERROR", "3": "ERROR",
    "4": "WARNING", "5": "INFO", "6": "INFO", "7": "INFO",
}


def parse_journal_line(line: str, line_number: int) -> LogEntry:
    """Parse one line of "journalctl -o json" output."""
    unparsed = LogEntry(line_number=line_number, raw=line, message=line.strip())
    try:
        record = json.loads(line)
        message = record.get("MESSAGE") or ""
        if isinstance(message, list):  # non-UTF-8 text arrives as byte values
            message = bytes(message).decode("utf-8", errors="replace")
        microseconds = int(record["__REALTIME_TIMESTAMP"])
        timestamp = datetime.fromtimestamp(microseconds / 1_000_000)
        pid = str(record.get("_PID", ""))
    except (ValueError, TypeError, KeyError, AttributeError,
            OverflowError, OSError):
        return unparsed

    entry = LogEntry(
        line_number=line_number,
        raw=line,
        message=str(message),
        timestamp=timestamp,
        hostname=record.get("_HOSTNAME"),
        process=record.get("SYSLOG_IDENTIFIER") or record.get("_COMM"),
        pid=int(pid) if pid.isdigit() else None,
        parsed=True,
    )
    severity = PRIORITY_SEVERITY.get(str(record.get("PRIORITY")))
    if severity:
        entry.severity, entry.severity_source = severity, "explicit"
    return entry


def parse_journal_lines(lines: Iterable[str]) -> Iterator[LogEntry]:
    """Parse many journal JSON lines, skipping blank ones."""
    for line_number, line in enumerate(lines, start=1):
        if line.strip():
            yield parse_journal_line(line, line_number)
