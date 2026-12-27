"""Tests for classification, analysis, reports and the command line."""

import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from analyzer import analyze, normalize_message  # noqa: E402
from classifier import classify, detect_category, detect_severity  # noqa: E402
from main import main  # noqa: E402
from parser import parse_lines  # noqa: E402
from reader import read_lines  # noqa: E402
from reporter import clean, export_csv, export_json  # noqa: E402

SAMPLE = str(ROOT / "logs" / "sample.log")


def load_sample():
    return [classify(e) for e in parse_lines(read_lines(SAMPLE))]


class ClassifierTests(unittest.TestCase):
    def test_severity(self):
        cases = {
            "ERROR: broken": ("ERROR", "explicit"),
            "<warn>  dhcp timed out": ("WARNING", "explicit"),
            "INFO: finished with 0 errors": ("INFO", "explicit"),
            "Failed password for root": ("WARNING", "inferred"),
            "nginx.service: Failed": ("ERROR", "inferred"),
            'page "error-codes" loaded successfully': ("INFO", "inferred"),
            "TTY=x ; COMMAND=/bin/grep error": ("UNKNOWN", "none"),
        }
        for message, expected in cases.items():
            self.assertEqual(detect_severity(message), expected, message)

    def test_category(self):
        cases = {
            ("sshd", "Failed password"): "Authentication",
            ("systemd", "nginx.service: Failed"): "Service",
            ("kernel", "I/O error, dev sdb"): "Storage",
            ("app", "DNS resolution failure"): "Network",
            ("kernel", "Out of memory"): "System",
            ("app", "hello"): "Unknown",
        }
        for (process, message), expected in cases.items():
            self.assertEqual(detect_category(process, message), expected)


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.entries = load_sample()
        self.summary = analyze(self.entries)

    def test_counts(self):
        self.assertEqual(self.summary["total_entries"], 44)
        self.assertEqual(self.summary["malformed_entries"], 4)
        self.assertEqual(self.summary["severity"], {
            "ERROR": 13, "WARNING": 11, "INFO": 11, "UNKNOWN": 9})
        self.assertEqual(sum(self.summary["category"].values()), 44)
        self.assertEqual(self.summary["failed_logins"], 5)
        self.assertEqual(self.summary["failed_login_sources"]["203.0.113.45"],
                         3)

    def test_recurring_issues(self):
        found = {(i["process"], i["message"]): i["count"]
                 for i in self.summary["recurring_issues"]}
        self.assertEqual(found[("systemd", "nginx.service: Failed with result "
                                "'exit-code'.")], 3)
        self.assertEqual(found[("monitor", "WARNING: Disk space on /var is "
                                "<N>% used")], 3)

    def test_normalize(self):
        self.assertEqual(
            normalize_message("[ 12.5] from 10.0.0.1 port 22"),
            "from <IP> port <N>")

    def test_one_ssh_attempt_is_counted_once(self):
        for program in ("sshd", "sshd-session"):
            entries = [classify(e) for e in parse_lines([
                f"Dec 26 10:00:00 web01 {program}[1]: pam_unix(sshd:auth): "
                "authentication failure; rhost=192.0.2.1",
                f"Dec 26 10:00:01 web01 {program}[1]: Failed password for "
                "root from 192.0.2.1 port 22 ssh2"])]
            self.assertEqual(analyze(entries)["failed_logins"], 1, program)

    def test_empty_input(self):
        self.assertEqual(analyze([])["total_entries"], 0)


class ReportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_csv_and_formula_protection(self):
        entries = [classify(e) for e in parse_lines(
            ["Dec 26 10:00:00 web01 app: =1+1"])]
        with export_csv(entries, self.folder).open(newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(rows[0]["message"], "'=1+1")

    def test_json(self):
        path = export_json(analyze(load_sample()), self.folder)
        self.assertEqual(json.loads(path.read_text())["total_entries"], 44)

    def test_control_characters_removed(self):
        self.assertNotIn("\x1b", clean("\x1b[31mred"))


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main(list(args))
        return status, out.getvalue(), err.getvalue()

    def test_report(self):
        status, out, _ = self.run_cli("--file", SAMPLE)
        self.assertEqual(status, 0)
        self.assertIn("Total Entries: 44", out)

    def test_filters(self):
        _, out, _ = self.run_cli("--file", SAMPLE, "--severity", "error")
        self.assertIn("Total Entries: 13", out)
        _, out, _ = self.run_cli("--file", SAMPLE, "--service", "nginx")
        self.assertIn("Total Entries: 5 ", out)
        _, out, _ = self.run_cli("--file", SAMPLE, "--until", "2000-01-01")
        self.assertIn("No entries match", out)

    def test_missing_file(self):
        status, _, err = self.run_cli("--file", "no-such.log")
        self.assertEqual(status, 1)
        self.assertIn("not found", err)

    def test_empty_file(self):
        with tempfile.NamedTemporaryFile() as handle:
            status, out, _ = self.run_cli("--file", handle.name)
        self.assertEqual(status, 0)
        self.assertIn("empty", out)


if __name__ == "__main__":
    unittest.main()
