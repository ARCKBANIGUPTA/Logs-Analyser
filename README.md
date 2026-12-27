# Linux Log Analyzer

A small command-line tool that reads Linux system logs, classifies each entry,
finds recurring problems and writes reports. It uses only the Python standard
library.

## Problem statement
A server writes thousands of log lines. Reading them by eye is slow, and a
repeated failure or a burst of bad logins is easy to miss. An administrator
needs a quick summary that shows where to look first.

## Objectives
- Read logs safely, without ever changing them.
- Turn free text into structured fields.
- Flag errors and warnings, and say whether the level was written or guessed.
- Group events by area and surface recurring issues.
- Export results for further analysis.

## Features
- Traditional (`Dec 26 08:00:01`) and ISO 8601 timestamps.
- Severity: ERROR, WARNING, INFO, UNKNOWN, marked explicit or inferred.
- Categories: Authentication, Network, Storage, Service, System, Unknown.
- Failed login count with source addresses.
- Recurring errors and warnings, and the latest errors.
- CSV and JSON export.
- Filters by severity, service and date.
- systemd journal input (Linux only).

## Technology stack
Python 3.9 or newer: `re`, `collections`, `argparse`, `datetime`, `csv`,
`json`, `subprocess`, `unittest`.

## Architecture
```mermaid
flowchart LR
    F[Log file] --> R[reader.py]
    J[journalctl] --> R
    R --> P[parser.py]
    P --> C[classifier.py]
    C --> A[analyzer.py]
    C --> O[reporter.py]
    A --> O
    O --> T[Terminal]
    O --> X[CSV / JSON in reports/]
    M[main.py] -. controls .-> R
```

## Folder structure
```
.
├── logs/sample.log      synthetic test data
├── reports/             generated reports
├── src/
│   ├── main.py          command line and filters
│   ├── reader.py        safe file and journal reading
│   ├── parser.py        text to LogEntry
│   ├── classifier.py    severity and category rules
│   ├── analyzer.py      counts and recurring issues
│   └── reporter.py      terminal, CSV, JSON
├── tests/
├── INTERVIEW.md
└── README.md
```

## Installation
Nothing to install beyond Python 3. Check with:
```
python3 --version
```
Then run every command from the project folder.

## Usage
These commands are the same on macOS and Linux.
```
python3 src/main.py --file logs/sample.log
python3 src/main.py --file logs/sample.log --severity ERROR
python3 src/main.py --file logs/sample.log --service nginx
python3 src/main.py --file logs/sample.log --since 2026-12-26 --until 2026-12-26
python3 src/main.py --file logs/sample.log --export csv
python3 src/main.py --file logs/sample.log --export json
python3 -m unittest discover -s tests -v
python3 src/main.py --help
```

### Differences between macOS and Linux
| Topic | macOS | Ubuntu |
|---|---|---|
| Real logs | `/var/log/system.log` | `/var/log/syslog`, `auth.log`, `kern.log` |
| `--journal` | not available, the tool says so | `python3 src/main.py --journal --lines 500` |

Some system logs need extra permission. Prefer adding your user to the right
group (`adm` on Ubuntu) over running the tool with `sudo`.

## Sample output
From `python3 src/main.py --file logs/sample.log` (important events shortened):
```
==================== LINUX LOG ANALYZER ====================
Source: logs/sample.log
Total Entries: 44 (malformed: 4)

Severity Summary:
  ERROR: 13
  WARNING: 11
  INFO: 11
  UNKNOWN: 9

Category Summary:
  Authentication: 10
  Network: 7
  Storage: 6
  Service: 10
  System: 5
  Unknown: 6

Failed Authentication Events: 5
  from 203.0.113.45: 3
  from 198.51.100.7: 1
  from 192.0.2.20: 1

Top Recurring Errors and Warnings:
  1. [ERROR] systemd: nginx.service: Failed with result 'exit-code'. - 3 occurrences
  2. [WARNING] monitor: WARNING: Disk space on /var is <N>% used - 3 occurrences
  ...
```

## Troubleshooting examples
The investigation commands below run on the **Linux server** being diagnosed.

### 1. A web server will not start
`python3 src/main.py --file logs/sample.log --service nginx` shows
`bind() to 0.0.0.0:80 failed (98: Address already in use)` followed by repeated
`nginx.service: Failed` lines. Another program holds port 80.
```
sudo ss -ltnp | grep ':80'       # macOS: sudo lsof -iTCP:80 -sTCP:LISTEN
systemctl status nginx
journalctl -u nginx --since today
```

### 2. Possible SSH password guessing
The report shows 5 failed logins, 3 from `203.0.113.45`, against `admin` and
`root`. Check whether any login from that address succeeded.
```
grep '203.0.113.45' /var/log/auth.log
last -n 20
```
Then consider key-only login, `PermitRootLogin no`, a firewall rule or fail2ban.

### 3. A failing disk
`python3 src/main.py --file logs/sample.log --severity ERROR` shows
`I/O error, dev sdb` and `EXT4-fs error`. Back up first, then check the drive.
```
dmesg | grep -i sdb
lsblk
sudo smartctl -a /dev/sdb        # from the smartmontools package
```
Run `fsck` only on an unmounted filesystem.

### 4. Name resolution failures
`DNS resolution failure for updates.example.com: timeout`
```
resolvectl status
dig updates.example.com          # also on macOS
ip link show                     # macOS: ifconfig
```

## Limitations
- Keyword rules can misjudge unfamiliar wording; many lines stay UNKNOWN.
  Plain informational macOS `system.log` messages are a common case.
- Traditional timestamps have no year, so it is assumed.
- ISO timestamps lose their time zone, so logs from different zones do not line up.
- One log file per run. Compressed (`.gz`) logs are not read.
- The whole set of entries is held in memory, so very large files need a lot of it.
- "message repeated N times" lines are counted once.
- Failed logins are recognized from SSH and PAM wording only.
- `--journal` has been tested with synthetic data only, not on a live Linux system.
- The tool has been run on macOS only.

## Future improvements
- Read several files and `.gz` archives.
- Load classification rules from a JSON file.
- Stream the analysis to keep memory use flat.
- A follow mode, like `tail -f`.
