"""Everything S4nt3t remembers, in one SQLite file."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, allow TEXT NOT NULL, exclude TEXT NOT NULL,
  rate REAL NOT NULL, headers TEXT NOT NULL, user_agent TEXT NOT NULL,
  rules_ok INTEGER NOT NULL, local_target INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY, program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  status TEXT NOT NULL, step TEXT NOT NULL DEFAULT '', done TEXT NOT NULL DEFAULT '[]',
  deep INTEGER NOT NULL DEFAULT 0, pid INTEGER, stop INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '[]',
  started REAL NOT NULL, finished REAL);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_scan ON scans(program_id)
  WHERE status IN ('queued', 'running');
CREATE TABLE IF NOT EXISTS items (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, value TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}',
  UNIQUE(scan_id, kind, value));
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  key TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
  url TEXT NOT NULL, param TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'candidate',
  source TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', check_note TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '[]', first_seen REAL NOT NULL, last_seen REAL NOT NULL,
  last_scan INTEGER, UNIQUE(program_id, key));
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY, program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  label TEXT NOT NULL, secret BLOB NOT NULL, created REAL NOT NULL,
  UNIQUE(program_id, label));
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER UNIQUE NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  body TEXT NOT NULL, reviewed INTEGER NOT NULL DEFAULT 0, edited INTEGER NOT NULL DEFAULT 0,
  updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  at REAL NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL, status INTEGER, blocked TEXT);
CREATE INDEX IF NOT EXISTS requests_by_scan ON requests(scan_id);
"""

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
STATUSES = ("candidate", "confirmed", "manual", "dismissed")
_JSON = {"allow", "exclude", "headers", "done", "notes", "evidence", "data"}


def home() -> Path:
    path = Path(os.environ.get("S4NT3T_HOME") or Path.home() / ".s4nt3t")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


class ScanBusy(RuntimeError):
    """This program already has a scan running."""


class Database:
    def __init__(self, path: Path | None = None):
        self.path = path or home() / "s4nt3t.db"
        self.conn = sqlite3.connect(
            self.path, timeout=15, isolation_level=None, check_same_thread=False
        )
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        self.path.chmod(0o600)

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    @staticmethod
    def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return {k: json.loads(row[k]) if k in _JSON else row[k] for k in row.keys()}

    def _all(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        return [self._row(r) for r in self.conn.execute(sql, args)]  # type: ignore[misc]

    def _one(self, sql: str, *args: Any) -> dict[str, Any] | None:
        return self._row(self.conn.execute(sql, args).fetchone())

    def _update(self, table: str, row_id: int, values: dict[str, Any]) -> None:
        packed = [json.dumps(v) if k in _JSON else v for k, v in values.items()]
        columns = ", ".join(f"{k}=?" for k in values)
        # Table and column names come from this module's callers, never from input.
        self.conn.execute(f"UPDATE {table} SET {columns} WHERE id=?", (*packed, row_id))  # noqa: S608

    # Programs

    def save_program(self, values: dict[str, Any], program_id: int | None = None) -> int:
        if program_id is not None:
            self._update("programs", program_id, values)
            return program_id
        cur = self.conn.execute(
            "INSERT INTO programs (name, allow, exclude, rate, headers, user_agent, rules_ok,"
            " local_target, created) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                values["name"],
                json.dumps(values["allow"]),
                json.dumps(values["exclude"]),
                values["rate"],
                json.dumps(values["headers"]),
                values["user_agent"],
                int(values["rules_ok"]),
                int(values["local_target"]),
                time.time(),
            ),
        )
        return int(cur.lastrowid or 0)

    def programs(self) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM programs ORDER BY name")

    def program(self, name_or_id: str | int) -> dict[str, Any] | None:
        column = "id" if isinstance(name_or_id, int) else "name"
        return self._one(f"SELECT * FROM programs WHERE {column}=?", name_or_id)  # noqa: S608

    def remove_program(self, program_id: int) -> None:
        self.conn.execute("DELETE FROM programs WHERE id=?", (program_id,))

    # Scans

    def create_scan(self, program_id: int, deep: bool = False) -> int:
        self.expire_dead_scans()
        try:
            cur = self.conn.execute(
                "INSERT INTO scans (program_id, status, deep, started) VALUES (?, 'queued', ?, ?)",
                (program_id, int(deep), time.time()),
            )
        except sqlite3.IntegrityError as exc:
            raise ScanBusy("This program already has a scan running.") from exc
        return int(cur.lastrowid or 0)

    def requeue_scan(self, scan_id: int) -> None:
        self.expire_dead_scans()
        try:
            self.conn.execute(
                "UPDATE scans SET status='queued', stop=0, error='', finished=NULL, pid=NULL,"
                " started=? WHERE id=?",
                (time.time(), scan_id),
            )
        except sqlite3.IntegrityError as exc:
            raise ScanBusy("This program already has a scan running.") from exc

    def expire_dead_scans(self) -> None:
        """A scan whose process is gone can't be running, whatever its row says."""
        for scan in self._all("SELECT * FROM scans WHERE status IN ('queued','running')"):
            if scan["pid"]:
                try:
                    os.kill(scan["pid"], 0)
                    continue
                except ProcessLookupError:
                    pass
                except PermissionError:
                    continue
            elif time.time() - scan["started"] < 30:
                continue
            self.update_scan(
                scan["id"], status="failed", finished=time.time(), error="The scan ended early."
            )

    def update_scan(self, scan_id: int, **values: Any) -> None:
        self._update("scans", scan_id, values)

    def scan(self, scan_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM scans WHERE id=?", scan_id)

    def scans(self, program_id: int | None = None) -> list[dict[str, Any]]:
        self.expire_dead_scans()
        if program_id is None:
            return self._all("SELECT * FROM scans ORDER BY id DESC")
        return self._all("SELECT * FROM scans WHERE program_id=? ORDER BY id DESC", program_id)

    def request_stop(self, program_id: int) -> bool:
        cur = self.conn.execute(
            "UPDATE scans SET stop=1 WHERE program_id=? AND status IN ('queued','running')",
            (program_id,),
        )
        return cur.rowcount > 0

    def stop_requested(self, scan_id: int) -> bool:
        row = self.conn.execute("SELECT stop FROM scans WHERE id=?", (scan_id,)).fetchone()
        return row is None or bool(row["stop"])

    def add_item(self, scan_id: int, kind: str, value: str, data: dict | None = None) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO items (scan_id, kind, value, data) VALUES (?,?,?,?)",
            (scan_id, kind, value, json.dumps(data or {})),
        )

    def items(self, scan_id: int, kind: str) -> list[dict[str, Any]]:
        return self._all(
            "SELECT value, data FROM items WHERE scan_id=? AND kind=? ORDER BY rowid", scan_id, kind
        )

    def latest_items(self, kind: str, program_id: int | None = None) -> list[dict[str, Any]]:
        """Each value once for its program, as the newest scan that saw it stored it."""
        # With MAX, SQLite takes the other columns from the row that holds the maximum.
        return self._all(
            "SELECT i.value, i.data, MAX(i.scan_id) AS scan_id, s.program_id, s.started"
            " FROM items i JOIN scans s ON s.id = i.scan_id"
            " WHERE i.kind = ? AND (? IS NULL OR s.program_id = ?)"
            " GROUP BY s.program_id, i.value ORDER BY i.value",
            kind,
            program_id,
            program_id,
        )

    def scan_map(self, scan_id: int) -> dict[str, list[dict[str, Any]]]:
        kinds = {"sites": "site", "pages": "page", "libraries": "library", "endpoints": "endpoint"}
        return {name: self.items(scan_id, kind) for name, kind in kinds.items()}

    def log_request(
        self, scan_id: int, method: str, url: str, status: int | None, blocked: str | None = None
    ) -> None:
        self.conn.execute(
            "INSERT INTO requests (scan_id, at, method, url, status, blocked) VALUES (?,?,?,?,?,?)",
            (scan_id, time.time(), method, url[:2000], status, blocked),
        )

    def request_counts(self, scan_id: int) -> dict[str, int]:
        row = self.conn.execute(
            "SELECT COUNT(*) - COUNT(blocked) AS sent, COUNT(blocked) AS blocked"
            " FROM requests WHERE scan_id=?",
            (scan_id,),
        ).fetchone()
        return {"sent": row["sent"], "blocked": row["blocked"]}

    def request_totals(self) -> dict[int, dict[str, int]]:
        """request_counts for every scan at once."""
        rows = self.conn.execute(
            "SELECT scan_id, COUNT(*) - COUNT(blocked) AS sent, COUNT(blocked) AS blocked"
            " FROM requests GROUP BY scan_id"
        )
        return {r["scan_id"]: {"sent": r["sent"], "blocked": r["blocked"]} for r in rows}

    def requests(self, scan_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM requests WHERE scan_id=? ORDER BY id", scan_id)

    def latest_requests(self, scan_id: int, count: int) -> list[dict[str, Any]]:
        rows = self._all(
            "SELECT * FROM requests WHERE scan_id=? ORDER BY id DESC LIMIT ?", scan_id, count
        )
        return rows[::-1]

    def blocked_summary(self, scan_id: int) -> list[dict[str, Any]]:
        return self._all(
            "SELECT blocked AS reason, COUNT(*) AS count FROM requests WHERE scan_id=?"
            " AND blocked IS NOT NULL GROUP BY blocked ORDER BY count DESC LIMIT 12",
            scan_id,
        )

    # Findings

    def record_finding(self, program_id: int, scan_id: int, key: str, values: dict) -> tuple:
        """Add a finding, or note that a known one was seen again. Returns (id, is_new)."""
        now = time.time()
        with self.transaction():
            known = self._one(
                "SELECT * FROM findings WHERE program_id=? AND key=?", program_id, key
            )
            if known:
                self._update("findings", known["id"], {"last_seen": now, "last_scan": scan_id})
                return known["id"], False
            cur = self.conn.execute(
                "INSERT INTO findings (program_id, key, kind, title, severity, url, param, source,"
                " detail, evidence, first_seen, last_seen, last_scan)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    program_id,
                    key,
                    values["kind"],
                    values["title"],
                    values["severity"],
                    values["url"],
                    values.get("param", ""),
                    values["source"],
                    values.get("detail", ""),
                    json.dumps(values.get("evidence", [])),
                    now,
                    now,
                    scan_id,
                ),
            )
            return int(cur.lastrowid or 0), True

    def findings(self, program_id: int | None = None, status: str | None = None) -> list[dict]:
        rows = self._all("SELECT * FROM findings ORDER BY id")
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        order = {"confirmed": 0, "manual": 1, "candidate": 2, "dismissed": 3}
        return sorted(
            (
                r
                for r in rows
                if (program_id is None or r["program_id"] == program_id)
                and (status is None or r["status"] == status)
            ),
            key=lambda r: (order[r["status"]], rank.get(r["severity"], 9), r["id"]),
        )

    def finding(self, finding_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM findings WHERE id=?", finding_id)

    def update_finding(self, finding_id: int, **values: Any) -> None:
        self._update("findings", finding_id, values)

    # Test accounts

    def add_account(self, program_id: int, label: str, secret: bytes) -> int:
        cur = self.conn.execute(
            "INSERT INTO accounts (program_id, label, secret, created) VALUES (?,?,?,?)"
            " ON CONFLICT(program_id, label) DO UPDATE SET secret=excluded.secret,"
            " created=excluded.created RETURNING id",
            (program_id, label, secret, time.time()),
        )
        return int(cur.fetchone()["id"])

    def accounts(self, program_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM accounts WHERE program_id=? ORDER BY label", program_id)

    def remove_account(self, program_id: int, label: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM accounts WHERE program_id=? AND label=?", (program_id, label)
        )
        return cur.rowcount > 0

    # Reports

    def report(self, finding_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM reports WHERE finding_id=?", finding_id)

    def reports(self, program_id: int | None = None) -> list[dict[str, Any]]:
        """Every report with the finding it describes, ones still to review first."""
        return self._all(
            "SELECT r.finding_id, r.reviewed, r.edited, r.updated, f.title, f.url, f.severity,"
            " f.status, f.program_id FROM reports r JOIN findings f ON f.id = r.finding_id"
            " WHERE f.status != 'dismissed' AND (? IS NULL OR f.program_id = ?)"
            " ORDER BY r.reviewed, r.updated DESC",
            program_id,
            program_id,
        )

    def save_report(self, finding_id: int, body: str, *, edited: bool) -> None:
        """Saving new text always clears the reviewed mark."""
        self.conn.execute(
            "INSERT INTO reports (finding_id, body, edited, updated) VALUES (?,?,?,?)"
            " ON CONFLICT(finding_id) DO UPDATE SET body=excluded.body, edited=excluded.edited,"
            " updated=excluded.updated, reviewed=0",
            (finding_id, body, int(edited), time.time()),
        )

    def mark_reviewed(self, finding_id: int) -> None:
        self.conn.execute("UPDATE reports SET reviewed=1 WHERE finding_id=?", (finding_id,))
