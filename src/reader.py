"""Read log files and the systemd journal safely.

Files are only ever opened for reading, so real system logs cannot be
modified, deleted or truncated by this tool.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Iterator


class LogReadError(Exception):
    """A log file could not be read. The message is meant for the user."""


def read_lines(path: str) -> Iterator[str]:
    """Yield each line of the file at *path* without its line ending.

    Lines are produced lazily, so a large log is never loaded into memory at
    once. An empty file simply yields nothing. Because this is a generator,
    errors are raised when iteration starts, not when it is called.

    Raises:
        LogReadError: if the file is missing, unreadable or not a file.
    """
    log_path = Path(path)
    try:
        # Reading a device or pipe could block forever, so reject it early.
        if log_path.exists() and not log_path.is_file():
            raise LogReadError(f"Not a regular file: {path}")

        # errors="replace" stops one bad byte from aborting the whole run.
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                yield line.rstrip("\r\n")
    except FileNotFoundError:
        raise LogReadError(f"Log file not found: {path}") from None
    except PermissionError:
        raise LogReadError(
            f"Permission denied: {path} (system logs may need sudo)"
        ) from None
    except OSError as error:
        raise LogReadError(f"Could not read {path}: {error.strerror}") from None


def read_journal(limit: int = 1000) -> Iterator[str]:
    """Yield the newest *limit* journal entries as JSON lines.

    Raises:
        LogReadError: if journalctl is missing (as on macOS) or fails.
    """
    if shutil.which("journalctl") is None:
        raise LogReadError(
            "journalctl is not available on this system; use --file instead"
        )
    command = ["journalctl", "-o", "json", "--no-pager", "-n", str(limit)]
    try:
        # A list of arguments with no shell, so nothing can be injected.
        result = subprocess.run(command, capture_output=True, text=True,
                                errors="replace", timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LogReadError(f"Could not run journalctl: {error}") from None
    if result.returncode != 0:
        raise LogReadError(f"journalctl failed: {result.stderr.strip()}")
    yield from result.stdout.splitlines()
