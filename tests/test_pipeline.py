import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "sql/logs/dummy_auth.log"
WINDOW = ROOT / "tests/fixtures/window.log"
REPORT = ROOT / "sql/threat_hunting.sql"
COMMAND = (
    [sys.executable, ROOT / "scripts/ingest.py"]
    if os.name == "nt"
    else [ROOT / "scripts/monitor.sh"]
)


def failure(time, user="admin", host="gateway", ip="192.0.2.7", port=8022):
    return f"{time} {host} sshd[110]: Failed password for {user} from {ip} port {port} ssh2\n"


class PipelineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="ssh test ")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.db = self.work / "security_project.db"
        self.log = self.work / "test input.log"

    def run_import(self, *args, ok=True):
        result = subprocess.run(
            [*COMMAND, *args],
            cwd=self.work,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Inserted", result.stdout)
        return result.stderr

    def rows(self, query):
        with closing(sqlite3.connect(self.db)) as db:
            return db.execute(query).fetchall()

    def reports(self):
        query = ""
        for line in REPORT.read_text().splitlines(keepends=True):
            query += line
            if sqlite3.complete_statement(query):
                yield self.rows(query)
                query = ""
        self.assertFalse(query.strip())

    def test_sample_totals_and_timeline(self):
        self.run_import()
        windows, sources, users, latest = self.reports()
        self.assertEqual(windows, [])
        self.assertEqual(
            sources, [("10.0.0.5", 2), ("192.168.1.10", 2), ("203.0.113.8", 1)]
        )
        self.assertEqual(users, [("root", 2, 0), ("user1", 2, 0), ("admin", 1, 1)])
        self.assertEqual(latest[0][0], "2025-12-10T10:15:30.000000Z")

    def test_window_crosses_clock_boundary_and_excludes_other_hosts(self):
        self.assertIn(
            "Inserted 6, duplicates 0, malformed 0, ignored 1", self.run_import(WINDOW)
        )
        self.run_import(WINDOW)
        windows, sources, _, _ = self.reports()
        self.assertEqual(
            windows, [("gateway", "192.0.2.7", 5, "2025-12-10T10:03:00.000000Z")]
        )
        self.assertEqual(sources, [("192.0.2.7", 6)])

    def test_one_microsecond_outside_window(self):
        self.log.write_text(WINDOW.read_text().replace("10:03:00Z", "10:03:00.000001Z"))
        self.run_import(self.log)
        self.assertEqual(next(self.reports()), [])

    def test_busiest_window_wins_even_if_log_is_out_of_order(self):
        self.log.write_text(
            failure("2025-12-10T10:02:59Z")
            + failure("2025-12-10T10:02:59Z", ip="192.0.2.9")
            + WINDOW.read_text()
        )
        self.run_import(self.log)
        self.assertEqual(
            next(self.reports()),
            [("gateway", "192.0.2.7", 6, "2025-12-10T10:03:00.000000Z")],
        )

    def test_original_sample_includes_valid_and_invalid_users(self):
        self.assertIn("Inserted 5", self.run_import())
        self.assertEqual(
            self.rows(
                "SELECT ip_address, username, invalid_user FROM log_history ORDER BY id"
            ),
            [
                ("192.168.1.10", "root", 0),
                ("192.168.1.10", "admin", 1),
                ("10.0.0.5", "user1", 0),
                ("10.0.0.5", "user1", 0),
                ("203.0.113.8", "root", 0),
            ],
        )
        self.assertEqual(
            self.rows("SELECT source_time, event_time FROM log_history WHERE id = 1"),
            [("Dec 10 08:32:01", "2025-12-10T08:32:01.000000Z")],
        )

    def test_overlapping_files_only_add_new_events(self):
        self.run_import()
        self.assertIn("Inserted 0, duplicates 5", self.run_import())
        last = SAMPLE.read_text().splitlines()[-1]
        self.log.write_text(last + "\n" + failure("Dec 10 10:15:31"))
        self.assertIn(
            "Inserted 1, duplicates 1", self.run_import("--year", "2025", self.log)
        )
        self.assertEqual(self.rows("SELECT COUNT(*) FROM log_history"), [(6,)])

    def test_timestamp_offset_and_two_connections_in_the_same_second(self):
        stamp = "Jan  1 00:10:00"
        self.log.write_text(failure(stamp) + failure(stamp, port=8023))
        self.run_import("--year", "2026", "--utc-offset", "+01:00", self.log)
        self.assertEqual(
            self.rows(
                "SELECT event_time, COUNT(*) FROM log_history GROUP BY event_time"
            ),
            [("2025-12-31T23:10:00.000000Z", 2)],
        )

    def test_ipv6_fractional_time_quoted_username_and_crlf(self):
        line = failure("2026-01-01T01:02:03.125+01:00", "o'neill", ip="2001:0db8::a")
        line = (
            line.replace("sshd[110]", "sshd-session[123]").rstrip() + " [preauth]\r\n"
        )
        self.log.write_bytes(line.encode())
        self.run_import(self.log)
        self.assertEqual(
            self.rows("SELECT username, ip_address, event_time FROM log_history"),
            [("o'neill", "2001:db8::a", "2026-01-01T00:02:03.125000Z")],
        )

    def test_bad_records_are_counted_and_do_not_hide_later_failures(self):
        t = "2026-03-01T00:00:00Z"
        line = failure(t)
        self.log.write_text(
            failure("2026-02-29T00:00:00Z")
            + failure(t, ip="999.1.2.3")
            + failure(t, port=65536)
            + failure(t, port=0)
            + failure(t, user="invalid user")
            + line.replace("from ", "")
            + line.replace("sshd[110]", "other[110]")
            + line.replace("Failed", "Accepted")
            + "\n"
            + line
        )
        self.assertIn(
            "Inserted 1, duplicates 0, malformed 6, ignored 3",
            self.run_import(self.log),
        )
        self.assertEqual(self.rows("SELECT username FROM log_history"), [("admin",)])

    def test_missing_year_rolls_back_earlier_rows(self):
        self.run_import()
        self.log.write_text(
            failure("2025-12-11T03:00:00Z") + failure("Dec 11 03:01:00")
        )
        self.assertIn("--year", self.run_import(self.log, ok=False))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM log_history"), [(5,)])

    def test_old_database_is_left_intact(self):
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("""
                CREATE TABLE log_history (id INTEGER PRIMARY KEY, ip_address TEXT,
                                          username TEXT, event_time TEXT);
                INSERT INTO log_history VALUES (1, '192.0.2.1', 'server', 'old import');
            """)
        self.assertIn("--db", self.run_import(ok=False))
        self.assertEqual(
            self.rows("SELECT event_time FROM log_history"), [("old import",)]
        )
        self.run_import("--db", self.work / "fresh.db")

    def test_missing_input_does_not_create_a_database(self):
        self.run_import(self.log, ok=False)
        self.assertFalse(self.db.exists())

    def test_using_the_log_as_the_database_leaves_it_untouched(self):
        self.log.touch()
        message = self.run_import("--db", self.log, self.log, ok=False)
        self.assertIn("separate from the input", message)
        self.assertEqual(self.log.read_bytes(), b"")

    def test_link_to_the_input_cannot_be_used_as_a_database(self):
        self.log.touch()
        try:
            os.link(self.log, self.db)
        except PermissionError:
            self.skipTest("This environment blocks hard links")
        self.run_import(self.log, ok=False)
        self.assertEqual(self.log.read_bytes(), b"")

    def test_empty_file_is_a_noop(self):
        self.log.touch()
        self.assertIn("Read 0 lines. Inserted 0", self.run_import(self.log))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM log_history"), [(0,)])

    def test_larger_batch_with_repeated_input(self):
        lines = [
            failure(f"2026-01-01T12:{i // 60:02d}:{i % 60:02d}Z", f"user{i % 20}")
            for i in range(1000)
        ]
        self.log.write_text("".join(lines + lines[:50]))
        self.assertIn("Inserted 1000, duplicates 50", self.run_import(self.log))
        self.assertEqual(
            self.rows("SELECT COUNT(*), COUNT(DISTINCT username) FROM log_history"),
            [(1000, 20)],
        )


if __name__ == "__main__":
    unittest.main()
