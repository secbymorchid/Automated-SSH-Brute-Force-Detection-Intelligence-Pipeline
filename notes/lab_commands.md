# Checking the SSH import

## Why the username used to be `server`

These are the first two lines of [the sample](../sql/logs/dummy_auth.log).

```text
Dec 10 08:32:01 server sshd[1234]: Failed password for root from 192.168.1.10 port 22 ssh2
Dec 10 08:32:05 server sshd[1235]: Failed password for invalid user admin from 192.168.1.10 port 22 ssh2
```

Counting fields from the left gives `server` in position four for both records. Even choosing the ninth field would only fix the first record. The second one has two extra words before the account name.

The parser looks for `Failed password for` after the SSH process tag and skips `invalid user` when it appears. It also checks where the address and port begin. To inspect the parsed fields before the database step, run this from the repository root.

```bash
awk -f scripts/parse.awk sql/logs/dummy_auth.log
```

Each event carries a line number, timestamp, host, process, account, invalid-user flag, address and port. A line number on its own marks a malformed candidate. The last line reports the file length. The importer checks that AWK finished before committing the batch.

## Reconcile the source and database

Use an unused database name for this check.

```bash
./scripts/monitor.sh --db sample.db
./scripts/monitor.sh --db sample.db
sqlite3 -readonly -header -column sample.db \
  'SELECT source_time, username, invalid_user, ip_address FROM log_history ORDER BY event_time, id;'
```

| Source timestamp | Username | Invalid user | Source address |
| --- | --- | ---: | --- |
| Dec 10 08:32:01 | root | 0 | 192.168.1.10 |
| Dec 10 08:32:05 | admin | 1 | 192.168.1.10 |
| Dec 10 09:00:02 | user1 | 0 | 10.0.0.5 |
| Dec 10 09:00:05 | user1 | 0 | 10.0.0.5 |
| Dec 10 10:15:30 | root | 0 | 203.0.113.8 |

A second import should leave five rows. Notice the two `user1` records. They have the same host, process, user, address and port, but their times differ by three seconds. Both should survive.

## Read a match

Run the [window example](../README.md#see-a-window-that-crosses-the-hour). The report counts failures per host and IP across usernames. A fixed five-minute bucket starting on the hour would split this example in two and miss the match. A rolling window ending at 10:03 includes all five attempts on `gateway`.

The tests move the last record one microsecond later. It falls outside the five-minute span, and the match disappears. Another test checks that a second host or a different source address cannot inflate the count.

Before treating a match as an incident, check the host clock, whether the address is shared, and whether a service was retrying an expired password. Look for successful logins in the original logs. This database only stores password failures.

## Handling errors

- **Missing year** — Provide the year of the traditional syslog records. The whole batch rolls back if the year is missing.
- **Malformed event** — The importer reports up to three line numbers on standard error and counts all malformed candidates. Check those lines locally. Other valid records in the batch still load.
- **Legacy table** — Reimport into a different database. The old table cannot tell you when each login attempt happened.
- **Ignored line** — The line did not match the expected SSH password-failure prefix. Check the log format if most of the file is ignored.
