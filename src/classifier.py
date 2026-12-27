"""Give each log entry a severity and a category using ordered rules."""

from __future__ import annotations

import re
from typing import FrozenSet, NamedTuple, Pattern, Tuple

from parser import LogEntry

# ---------------------------------------------------------------- Severity

# A level the program wrote itself, at the start of the message:
# "ERROR: ...", "<warn> ..." or "nginx: [emerg] ...".
EXPLICIT_LEVEL = re.compile(
    r"^(?:[\w.-]+: )?"
    r"(?:(?P<label>EMERG|ALERT|CRITICAL|FATAL|ERROR|WARNING|WARN|NOTICE|INFO):"
    r"|[\[<](?P<tag>(?i:emerg|alert|crit|error|err|warning|warn|notice|info))"
    r"[\]>])"
)

LEVEL_NAMES = {
    "emerg": "ERROR", "alert": "ERROR", "crit": "ERROR", "critical": "ERROR",
    "fatal": "ERROR", "error": "ERROR", "err": "ERROR",
    "warning": "WARNING", "warn": "WARNING",
    "notice": "INFO", "info": "INFO",
}

# Text that mentions errors without reporting one. It is removed before
# guessing: "0 errors", "no failures", and the command a sudo user typed.
HARMLESS_TEXT = re.compile(
    r"\b(?:0|no|zero|without) (?:errors?|failures?|warnings?)\b"
    r"|\bCOMMAND=.*",
    re.IGNORECASE,
)

# Checked from top to bottom; the first match wins, so specific rules go first.
# (?<![\w-]) and (?![\w-]) stop "error-codes" from counting as "error".
INFERENCE_RULES: Tuple[Tuple[str, Pattern[str]], ...] = tuple(
    (severity, re.compile(pattern, re.IGNORECASE))
    for severity, pattern in (
        # A rejected login is a security warning, not a broken system.
        ("WARNING", r"failed password|authentication failure|invalid user"),
        ("ERROR", r"(?<![\w-])(?:errors?|failed|failure)(?![\w-])"
                  r"|out of memory|segfault|kernel panic|connection refused"),
        ("WARNING", r"(?<![\w-])warn(?:ing)?(?![\w-])|timed out|\btimeout\b"
                    r"|degraded|link is down"),
        ("INFO", r"\baccepted (?:password|publickey)\b|session (?:opened|closed)"
                 r"|\b(?:started|starting|stopped|finished|completed)\b"
                 r"|successfully|link is up"),
    )
)


def detect_severity(message: str) -> Tuple[str, str]:
    """Return (severity, source) for a message.

    An explicit level always wins over a guess based on keywords.
    """
    match = EXPLICIT_LEVEL.match(message)
    if match:
        level = (match["label"] or match["tag"]).lower()
        return LEVEL_NAMES[level], "explicit"

    text = HARMLESS_TEXT.sub("", message)
    for severity, pattern in INFERENCE_RULES:
        if pattern.search(text):
            return severity, "inferred"
    return "UNKNOWN", "none"


# ---------------------------------------------------------------- Category

class CategoryRule(NamedTuple):
    """An entry matches if its process is listed or its message matches."""

    category: str
    processes: FrozenSet[str]
    pattern: Pattern[str]


def _rule(category: str, processes: str, pattern: str) -> CategoryRule:
    """Build a rule from a space-separated process list and a regex."""
    return CategoryRule(category, frozenset(processes.split()),
                        re.compile(pattern, re.IGNORECASE))


# Order matters: "Failed password" from sshd must be Authentication before
# any later rule sees it. To extend, add a name or a pattern here.
CATEGORY_RULES = (
    _rule("Authentication", "sshd sshd-session sudo su login passwd useradd authd",
          r"pam_unix|authentication fail|(?:failed|accepted) "
          r"(?:password|publickey)"),
    _rule("Storage", "smartd mdadm",
          r"I/O error|EXT4-fs|\bXFS\b|blk_update_request|disk space"
          r"|filesystem|\bsd[a-z]\d*\b"),
    _rule("Network",
          "NetworkManager systemd-resolved systemd-networkd dhclient",
          r"\bDNS\b|\bdhcp|\beth\d|link is (?:up|down)"
          r"|connection (?:refused|timed out)|\bnetwork\b"),
    _rule("Service", "nginx apache2 mysqld dockerd cron",
          r"\.service\b|failed to start"
          r"|^(?:starting|started|stopping|stopped|finished) "),
    _rule("System", "kernel systemd syslogd rsyslogd CRON",
          r"out of memory"),
)


def detect_category(process: str, message: str) -> str:
    """Return the category of the first matching rule, else "Unknown"."""
    for rule in CATEGORY_RULES:
        if process in rule.processes or rule.pattern.search(message):
            return rule.category
    return "Unknown"


def classify(entry: LogEntry) -> LogEntry:
    """Fill in the entry's severity and category, then return it.

    Malformed lines are left as UNKNOWN: their text cannot be trusted.
    """
    if entry.parsed:
        # The journal already supplies a level; never overwrite it.
        if entry.severity_source != "explicit":
            entry.severity, entry.severity_source = detect_severity(
                entry.message)
        entry.category = detect_category(entry.process or "", entry.message)
    return entry
