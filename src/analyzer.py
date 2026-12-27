"""Count, group and summarize classified log entries."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, List, Optional

from parser import LogEntry

SEVERITIES = ("ERROR", "WARNING", "INFO", "UNKNOWN")
CATEGORIES = ("Authentication", "Network", "Storage", "Service", "System",
              "Unknown")

# Details that differ between two occurrences of the same problem. Applied in
# order: IP addresses must be replaced before plain numbers.
NORMALIZE_RULES = (
    (re.compile(r"^(?:<\w+>\s+)?\[\s*\d+\.\d+\]\s*"), ""),  # kernel uptime
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"\b\d+\b"), "<N>"),
)

# sshd logs "Failed password" and also a PAM "authentication failure" for the
# same attempt, so the PAM line is only counted for other programs.
FAILED_SSH = re.compile(r"failed (?:password|publickey)", re.IGNORECASE)
FAILED_PAM = re.compile(r"authentication failure", re.IGNORECASE)
SOURCE_IP = re.compile(r"\bfrom (?P<ip>[0-9a-fA-F.:]+) port \d+")


def normalize_message(message: str) -> str:
    """Replace variable parts so repeats of one problem group together."""
    for pattern, replacement in NORMALIZE_RULES:
        message = pattern.sub(replacement, message)
    return message.strip()


def is_failed_login(entry: LogEntry) -> bool:
    """Return True if the entry records one failed authentication attempt."""
    if entry.category != "Authentication":
        return False
    if FAILED_SSH.search(entry.message):
        return True
    return (not (entry.process or "").startswith("sshd")
            and bool(FAILED_PAM.search(entry.message)))


def recurring_issues(entries: List[LogEntry],
                     limit: int = 5) -> List[Dict[str, Any]]:
    """Return errors and warnings seen at least twice, most frequent first."""
    counts = Counter(
        (entry.severity, entry.process or "-", normalize_message(entry.message))
        for entry in entries
        if entry.severity in ("ERROR", "WARNING")
    )
    return [
        {"severity": severity, "process": process, "message": message,
         "count": count}
        for (severity, process, message), count in counts.most_common()
        if count > 1
    ][:limit]


def format_time(entry: LogEntry) -> Optional[str]:
    """Return the entry's time as text, or None if it has none."""
    if entry.timestamp is None:
        return None
    return entry.timestamp.strftime("%Y-%m-%d %H:%M:%S")


def analyze(entries: List[LogEntry]) -> Dict[str, Any]:
    """Build the summary used by the terminal report and the JSON export."""
    severity = Counter(entry.severity for entry in entries)
    category = Counter(entry.category for entry in entries)
    failed = [entry for entry in entries if is_failed_login(entry)]
    sources = Counter(
        match["ip"]
        for match in (SOURCE_IP.search(entry.message) for entry in failed)
        if match
    )
    errors = [entry for entry in entries if entry.severity == "ERROR"]

    return {
        "total_entries": len(entries),
        "malformed_entries": sum(not entry.parsed for entry in entries),
        "severity": {name: severity[name] for name in SEVERITIES},
        "category": {name: category[name] for name in CATEGORIES},
        "failed_logins": len(failed),
        "failed_login_sources": dict(sources.most_common(5)),
        "recurring_issues": recurring_issues(entries),
        "important_events": [
            {"time": format_time(entry), "process": entry.process or "-",
             "category": entry.category, "message": entry.message}
            for entry in errors[-10:]  # the ten latest errors in file order
        ],
    }
