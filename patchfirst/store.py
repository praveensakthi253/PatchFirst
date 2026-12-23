"""SQLite storage for AI verdicts, blueprint jobs and analyst reviews."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .blueprint import STATUSES, UNKNOWN, Verdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS verdicts (
    id INTEGER PRIMARY KEY, scan_key TEXT NOT NULL, vuln_id TEXT NOT NULL,
    status TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY, scan_key TEXT NOT NULL, image TEXT NOT NULL,
    vuln_ids TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY, scan_key TEXT NOT NULL, vuln_id TEXT NOT NULL,
    status TEXT NOT NULL, reason TEXT NOT NULL, reviewer TEXT NOT NULL,
    blind INTEGER NOT NULL, created_at TEXT NOT NULL
);
-- The database itself refuses changes, so a bug elsewhere cannot rewrite history.
CREATE TRIGGER IF NOT EXISTS reviews_no_update BEFORE UPDATE ON reviews
BEGIN SELECT RAISE(ABORT, 'reviews cannot be edited'); END;
CREATE TRIGGER IF NOT EXISTS reviews_no_delete BEFORE DELETE ON reviews
BEGIN SELECT RAISE(ABORT, 'reviews cannot be deleted'); END;
"""


@dataclass(frozen=True)
class Review:
    vuln_id: str
    status: str
    reason: str
    reviewer: str
    blind: bool  # True when made in the "Test the AI" tab, before the AI's answer was shown
    created_at: str = ""


@dataclass(frozen=True)
class Job:
    job_id: str
    scan_key: str
    image: str
    vuln_ids: list[str]
    status: str


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str | Path = "patchfirst.db"):
        self.path = str(path)
        with closing(self._connect()) as db:
            db.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def _read(self, sql: str, *values) -> list[sqlite3.Row]:
        with closing(self._connect()) as db:
            return db.execute(sql, values).fetchall()

    # AI verdicts: the newest row for each vulnerability is the current one.

    def add_verdicts(self, scan_key: str, verdicts: list[Verdict]) -> None:
        with closing(self._connect()) as db, db:
            self._insert_verdicts(db, scan_key, verdicts)

    @staticmethod
    def _insert_verdicts(db: sqlite3.Connection, scan_key: str, verdicts: list[Verdict]) -> None:
        db.executemany(
            "INSERT INTO verdicts (scan_key, vuln_id, status, detail, created_at) VALUES (?,?,?,?,?)",
            [
                (scan_key, v.vuln_id, v.status if v.status in STATUSES else UNKNOWN, v.detail, _now())
                for v in verdicts
            ],
        )

    def verdicts(self, scan_key: str) -> dict[str, Verdict]:
        rows = self._read("SELECT * FROM verdicts WHERE scan_key=? ORDER BY id", scan_key)
        return {r["vuln_id"]: Verdict(r["vuln_id"], r["status"], r["detail"]) for r in rows}

    # Blueprint jobs

    def add_job(self, job: Job) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO jobs VALUES (?,?,?,?,?,?)",
                (job.job_id, job.scan_key, job.image, json.dumps(job.vuln_ids), job.status, _now()),
            )

    def finish_job(self, job: Job, status: str, verdicts: list[Verdict]) -> None:
        """Save the verdicts and close the job together, so neither can happen alone."""
        with closing(self._connect()) as db, db:
            changed = db.execute(
                "UPDATE jobs SET status=? WHERE job_id=? AND status='open'", (status, job.job_id)
            )
            if changed.rowcount:  # Zero if another browser tab already finished it
                self._insert_verdicts(db, job.scan_key, verdicts)

    def open_jobs(self, scan_key: str) -> list[Job]:
        rows = self._read("SELECT * FROM jobs WHERE scan_key=? AND status='open'", scan_key)
        return [
            Job(r["job_id"], r["scan_key"], r["image"], json.loads(r["vuln_ids"]), r["status"])
            for r in rows
        ]

    # Analyst reviews: append only

    def add_review(self, scan_key: str, review: Review) -> None:
        if review.status not in STATUSES:
            raise ValueError("Unknown decision.")
        if not review.reason.strip() or not review.reviewer.strip():
            raise ValueError("Enter your name and a reason.")
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO reviews (scan_key, vuln_id, status, reason, reviewer, blind, created_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (scan_key, review.vuln_id, review.status, review.reason.strip(),
                 review.reviewer.strip(), int(review.blind), _now()),
            )

    def history(self, scan_key: str) -> list[Review]:
        """Every review, oldest first."""
        rows = self._read("SELECT * FROM reviews WHERE scan_key=? ORDER BY id", scan_key)
        return [
            Review(r["vuln_id"], r["status"], r["reason"], r["reviewer"], bool(r["blind"]), r["created_at"])
            for r in rows
        ]

    def reviews(self, scan_key: str) -> dict[str, Review]:
        """The latest review for each vulnerability."""
        return {review.vuln_id: review for review in self.history(scan_key)}
