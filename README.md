# SSH password failure analysis

[![SSH log checks](https://github.com/secbymorchid/Automated-SSH-Brute-Force-Detection-Intelligence-Pipeline/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/secbymorchid/Automated-SSH-Brute-Force-Detection-Intelligence-Pipeline/actions/workflows/checks.yml)

Which accounts show up in five failed SSH logins?

My first script got every IP address right and every username wrong. It read the fourth field, `server`, which was the hostname in all five lines. I kept [the original sample](sql/logs/dummy_auth.log) so you can check the fix.

The importer reads OpenSSH password failures from a file. The report flags **five or more failures from the same IP to the same host in any five minutes**. It runs locally and never changes access or firewall rules.

## Try the five-line sample

On Linux, use Bash, AWK, Python 3.10+ and SQLite 3.28+ with its command-line client. Python uses the standard library. From the repository root, run these commands as a regular user.

```bash
./scripts/monitor.sh
./scripts/monitor.sh
./scripts/monitor.sh --report
```

The first import creates `security_project.db` in your current directory. The second reads the same file.

```text
Read 5 lines. Inserted 5, duplicates 0, malformed 0, ignored 0.
Read 5 lines. Inserted 0, duplicates 5, malformed 0, ignored 0.
```

| Account | Failed passwords | Tagged as an invalid user by sshd |
| --- | ---: | ---: |
| root | 2 | 0 |
| user1 | 2 | 0 |
| admin | 1 | 1 |

No source reached the threshold. The busiest two addresses each accounted for two failures. When there are no matching windows, the report starts with the source totals.

**Upgrading from the original script?** The old table has import times and may contain incorrect usernames. Keep that database for reference and use `--db fresh.db` to import the original logs again. The importer leaves the old table untouched.

## See a window that crosses the hour

```bash
./scripts/monitor.sh --db window.db tests/fixtures/window.log
./scripts/monitor.sh --report window.db
```

| Host | Source IP | Failures | Window ending in UTC |
| --- | --- | ---: | --- |
| gateway | 192.0.2.7 | 5 | 2025-12-10 10:03:00 |

The first failure is at 09:58 and the fifth at 10:03. A sixth failure from that IP goes to `backup`. It appears in the source totals but stays out of the count for `gateway`. The importer ignores the successful login. [Inspect the seven lines](tests/fixtures/window.log).

The report shows the busiest qualifying window for each host and address, choosing the earliest end time for ties. Both endpoints count. It also lists the top five sources, top five usernames and ten latest failures across the database.

## Import a log

Use a separate database for your own data. Use only logs you have permission to analyse.

```bash
./scripts/monitor.sh --db review.db --year 2025 --utc-offset=+01:00 ./auth.log
./scripts/monitor.sh --report review.db
```

- **Traditional syslog** omits the year and time zone. Set `--year` from the log's collection date. The offset defaults to UTC. Split files that cross a year or offset change. The bundled December sample uses 2025 as a fixed example year.
- **ISO timestamps** such as `2025-12-10T09:32:01.125+01:00` carry their own offset. The importer accepts up to six fractional digits. It retains the source timestamp and stores a UTC value for ordering.
- **Input scope** covers single-token usernames in `sshd` and `sshd-session` password failures, including `invalid user`, IPv4 and IPv6. Other event types are ignored. The summary counts malformed candidate lines separately.
- **Repeat imports** compare the UTC timestamp, host, process tag, username, invalid-user flag, address and source port. If two events match on every field, they count once. A second connection in the same second can still count separately.

## How the pieces fit

```mermaid
flowchart LR
    A[OpenSSH log] --> B[AWK parser]
    B --> C[Python validation]
    C --> D[(SQLite)]
    D --> E[Read-only SQL report]
```

[Bash](scripts/monitor.sh) starts the import or opens a read-only report. [AWK](scripts/parse.awk) locates the username relative to the SSH message. [Python](scripts/ingest.py) checks addresses, ports and dates, then binds values in a single SQLite transaction. The [schema](sql/create_table.sql) enforces uniqueness. The [report queries](sql/threat_hunting.sql) use event time, even when logs arrive out of order.

## Verification and limits

```bash
python3 -m unittest discover -s tests -v
```

[GitHub Actions](https://github.com/secbymorchid/Automated-SSH-Brute-Force-Detection-Intelligence-Pipeline/actions/workflows/checks.yml) runs the tests and prints both example reports in each run summary. [Lab notes](notes/lab_commands.md) show how to verify the stored rows and interpret the results.

Five failures is a review threshold I chose for this lab. A mistyped password or a client retrying an old password can produce a similar pattern. Shared addresses can group unrelated people together, and slow or distributed attempts can fall below the threshold. Review the surrounding authentication logs before drawing a conclusion.

The database contains account names and addresses. Keep real logs and databases private. The examples in this repository use synthetic records.
