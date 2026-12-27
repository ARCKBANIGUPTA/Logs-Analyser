"""Tests for reading and parsing log lines."""

import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from parser import (parse_journal_line, parse_line, parse_lines,  # noqa: E402
                    parse_traditional_timestamp)
from reader import LogReadError, read_journal, read_lines  # noqa: E402

NOW = datetime(2026, 12, 27, 12, 0, 0)


class ParseLineTests(unittest.TestCase):
    def test_traditional_line(self):
        entry = parse_line("Dec  6 08:14:47 web01 sshd[1310]: Failed password",
                           1, NOW)
        self.assertTrue(entry.parsed)
        self.assertEqual(entry.timestamp, datetime(2026, 12, 6, 8, 14, 47))
        self.assertEqual((entry.hostname, entry.process, entry.pid),
                         ("web01", "sshd", 1310))
        self.assertEqual(entry.message, "Failed password")

    def test_iso_line(self):
        for offset in ("+05:30", "+0530", "Z", ""):
            entry = parse_line(
                f"2026-12-26T11:00:01.123456{offset} web02 kernel: hello",
                1, NOW)
            self.assertEqual(entry.timestamp,
                             datetime(2026, 12, 26, 11, 0, 1, 123456))
            self.assertIsNone(entry.pid)

    def test_launchd_label(self):
        entry = parse_line("Dec 26 08:00:00 Mac com.apple.xpc.launchd[1] "
                           "(com.apple.x[9]): Service exited", 1, NOW)
        self.assertEqual(entry.process, "com.apple.xpc.launchd")
        self.assertEqual(entry.message, "Service exited")

    def test_year_rollover(self):
        stamp = parse_traditional_timestamp("Dec 31 23:00:00",
                                            datetime(2027, 1, 2))
        self.assertEqual(stamp.year, 2026)

    def test_malformed_lines(self):
        for line in ("garbage", "Dec 26 web01 no time",
                     "Dec 26 11:30:00 web01",
                     "Dec 45 11:30:00 web01 app: bad date",
                     "2026-13-01T00:00:00 web01 app: bad month"):
            self.assertFalse(parse_line(line, 1, NOW).parsed, line)

    def test_continuation_lines_join_previous_entry(self):
        entries = list(parse_lines(
            ["Dec 26 10:30:00 web01 syslogd[88]: Notice:", "\tmore", "",
             "Dec 26 10:31:00 web01 app: next"], NOW))
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].message, "Notice: more")


class JournalTests(unittest.TestCase):
    def test_journal_record(self):
        line = json.dumps({
            "__REALTIME_TIMESTAMP": "1798268400000000", "_HOSTNAME": "web01",
            "SYSLOG_IDENTIFIER": "nginx", "_PID": "42", "PRIORITY": "3",
            "MESSAGE": "boom"})
        entry = parse_journal_line(line, 1)
        self.assertEqual((entry.process, entry.pid, entry.severity),
                         ("nginx", 42, "ERROR"))
        self.assertEqual(entry.severity_source, "explicit")

    def test_bad_journal_record(self):
        for line in ("not json", "[]", "{}"):
            self.assertFalse(parse_journal_line(line, 1).parsed, line)

    def test_missing_journalctl(self):
        with mock.patch("reader.shutil.which", return_value=None):
            with self.assertRaisesRegex(LogReadError, "not available"):
                list(read_journal())


class ReaderTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_missing_file(self):
        with self.assertRaisesRegex(LogReadError, "not found"):
            list(read_lines(str(self.folder / "nope.log")))

    def test_directory(self):
        with self.assertRaisesRegex(LogReadError, "Not a regular file"):
            list(read_lines(str(self.folder)))

    def test_permission_denied(self):
        with mock.patch("pathlib.Path.open", side_effect=PermissionError):
            with self.assertRaisesRegex(LogReadError, "Permission denied"):
                list(read_lines("any.log"))

    def test_empty_file(self):
        path = self.folder / "empty.log"
        path.touch()
        self.assertEqual(list(read_lines(str(path))), [])

    def test_invalid_bytes_do_not_crash(self):
        path = self.folder / "binary.log"
        path.write_bytes(b"ok\n\xff\xfe bad\n")
        self.assertEqual(len(list(read_lines(str(path)))), 2)


if __name__ == "__main__":
    unittest.main()
