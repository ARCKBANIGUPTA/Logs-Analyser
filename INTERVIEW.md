# Interview preparation

## Explanations

**1. Why Linux logs are important.** They record what the system and its
services did and when. They are the first evidence for troubleshooting,
security investigation and audit.

**2. syslog and the systemd journal.** syslog is a message format and protocol;
a daemon such as rsyslog writes plain text files. The journal is kept by
`systemd-journald` in an indexed binary form with fields such as unit, PID and
priority, and is read with `journalctl`. Ubuntu runs both: rsyslog receives
messages from the journal and writes the text files.

**3. `/var/log`.** The standard place for log files. It is under `/var` because
the content changes constantly. `logrotate` renames and compresses old files so
the disk does not fill.

**4. Reading and parsing.** `reader.read_lines` is a generator that yields one
line at a time. `parser.parse_line` matches the header (time, host), then the
process tag (name, PID, message) and builds a `LogEntry` dataclass. A line that
does not match is kept as unparsed rather than raising an error.

**5. Regular expressions.**
- `^` anchors at the start of the line.
- `(?P<name>...)` is a named group, read as `match["name"]`.
- `\d{2}:\d{2}:\d{2}` matches a clock time.
- `(?:\[(?P<pid>\d+)\])?` is an optional `[1234]`.
- `+?` is non-greedy: the process name stops at the first place the rest can match.
- `(?<![\w-])errors?(?![\w-])` matches `error` but not `error-codes`.

**6. Severity.** A level the program wrote (`ERROR:`, `<warn>`, `[emerg]`, or
journal `PRIORITY`) is used and marked explicit. Otherwise harmless phrases such
as `0 errors` are removed and ordered keyword rules give an inferred level.
If nothing matches, the level is UNKNOWN.

**7. Authentication failures.** Entries in the Authentication category that say
`Failed password` or `Failed publickey`, or a PAM `authentication failure` from
a program other than sshd. sshd logs both for one attempt, so counting both
would double the number.

**8. Investigating a failed service.**
```
systemctl --failed
systemctl status nginx
journalctl -u nginx -b --no-pager      # this boot
journalctl -u nginx -p err --since "1 hour ago"
journalctl -xeu nginx
```
Find the first error, not the last: later lines are often consequences. Fix
the cause, `systemctl restart nginx`, then check the status again.

**9. Value to administrators.** A quick first look: what is failing, how often,
and who is failing to log in. CSV and JSON feed spreadsheets or scripts.

**10. Limitations.** Keyword rules, no year in old timestamps, no time zones,
one file at a time, no live monitoring. It is a triage aid, not a replacement
for central logging or monitoring.

## Design points worth mentioning
- Files are opened read-only.
- Log text is untrusted: control characters are stripped before printing and
  CSV cells that look like formulas are quoted.
- `journalctl` is run with an argument list and no shell, avoiding injection.

## 15 technical questions

1. **Why a generator to read files?** It holds one line at a time while reading.
2. **Why `errors="replace"`?** One bad byte should not stop the analysis.
3. **`match` or `search`?** `match` tests from the start of the string; `search` anywhere.
4. **Why compile patterns?** Named, reused and not re-parsed on every line.
5. **Why `Counter`?** It counts hashable items and `most_common()` sorts them.
6. **How are similar messages grouped?** IPs and numbers become placeholders.
7. **Why does rule order matter?** The first match wins, so specific rules go first.
8. **What if a log has no year?** Use the current one, or the last if that is in the future.
9. **Where are SSH logins logged on Ubuntu?** `/var/log/auth.log` and the journal (`journalctl -u ssh`).
10. **`/var/log/syslog` or `dmesg`?** `dmesg` shows the kernel ring buffer only.
11. **How do you watch a log live?** `tail -F file` or `journalctl -f`.
12. **What does `journalctl -p err` show?** Priority 0 to 3: emergency to error.
13. **Why can reading logs be denied?** They are restricted; on Ubuntu the `adm` group may read them.
14. **What is log rotation?** Renaming, compressing and deleting old logs on a schedule.
15. **How would you scale this?** Stream the counts, read `.gz` files, or ship logs to a central system.
