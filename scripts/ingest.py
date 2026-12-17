"""Import OpenSSH password failures into SQLite using the standard library."""

import argparse
import os
import re
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "sql/logs/dummy_auth.log"
PARSER = ROOT / "scripts/parse.awk"
SCHEMA = ROOT / "sql/create_table.sql"
ISO_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-5][0-9])"
)

INSERT = """
    INSERT INTO log_history
        (event_time, source_time, host, process, username, invalid_user, ip_address, source_port)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (event_time, host, process, username, invalid_user, ip_address, source_port)
    DO NOTHING
"""


def utc_time(stamp, year, offset):
    if ISO_TIME.fullmatch(stamp):
        event = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    else:
        if not re.fullmatch(
            r"[A-Z][a-z]{2} [0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}", stamp
        ):
            raise ValueError("bad timestamp")
        if year is None:
            raise RuntimeError(
                "Syslog dates need --year YYYY. Use the year the log was written."
            )
        event = datetime.strptime(
            f"{year:04d} {stamp} {offset}", "%Y %b %d %H:%M:%S %z"
        )

    return (
        event.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def parse_row(fields, year, offset):
    stamp, host, process, user, invalid, address, port = fields
    if "%" in address or not 1 <= int(port) <= 65535:
        raise ValueError("bad address or port")
    return (
        utc_time(stamp, year, offset),
        stamp,
        host,
        process.rstrip(":"),
        user,
        int(invalid),
        str(ip_address(address)),
        int(port),
    )


def import_log(db, stream, year, offset):
    inserted = duplicates = malformed = 0
    total = None
    env = dict(os.environ, LC_ALL="C")
    with subprocess.Popen(
        ["awk", "-f", str(PARSER)], stdin=stream, stdout=subprocess.PIPE, env=env
    ) as awk:
        for row in awk.stdout:
            line, _, data = row.rstrip(b"\r\n").partition(b"\t")
            if line == b"lines":
                total = int(data)
                continue
            try:
                record = parse_row(data.decode("utf-8").split("\t"), year, offset)
            except (ValueError, OverflowError):
                malformed += 1
                # Keep account names and addresses out of diagnostic output.
                if malformed <= 3:
                    print(
                        f"Skipped malformed event on line {int(line)}.", file=sys.stderr
                    )
                continue
            if db.execute(INSERT, record).rowcount:
                inserted += 1
            else:
                duplicates += 1
    if awk.returncode or total is None:
        raise RuntimeError("AWK did not finish reading the log.")

    ignored = total - inserted - duplicates - malformed
    return (
        f"Read {total} lines. Inserted {inserted}, duplicates {duplicates}, "
        f"malformed {malformed}, ignored {ignored}."
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "log",
        nargs="?",
        type=Path,
        default=SAMPLE,
        help="defaults to the five-line sample",
    )
    cli.add_argument(
        "--db", type=Path, default=Path("security_project.db"), help="SQLite file"
    )
    cli.add_argument("--year", type=int, help="year of a traditional syslog file")
    cli.add_argument(
        "--utc-offset",
        default="+00:00",
        help="syslog offset such as +01:00 (default UTC)",
    )
    args = cli.parse_args()
    if args.year is not None and not 1 <= args.year <= 9999:
        cli.error("--year must be between 1 and 9999")
    if not re.fullmatch(r"[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]", args.utc_offset):
        cli.error("--utc-offset must look like +01:00 or -05:00")
    if args.year is None and args.log.resolve() == SAMPLE:
        args.year = 2025

    # SQLite can turn an empty input file into a database, even via a symlink.
    if args.db.exists() and args.log.samefile(args.db):
        cli.error("Choose a database file separate from the input log.")

    os.umask(0o077)
    with args.log.open("rb") as log, closing(sqlite3.connect(args.db)) as db, db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(log_history)")}
        if columns and "source_time" not in columns:
            raise RuntimeError(
                "Legacy log_history uses import times. Keep that file and use --db new.db "
                "to reimport the original logs."
            )
        # Commit the schema and rows together only after AWK has finished.
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA.read_text(encoding="utf-8"))
        result = import_log(db, log, args.year, args.utc_offset)
    print(result)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, sqlite3.Error) as exc:
        sys.exit(f"Import failed: {exc}")
