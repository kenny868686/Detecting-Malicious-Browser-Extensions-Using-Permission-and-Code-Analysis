"""Append-only review history with one sample identity across versions."""

import json
import sqlite3
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
    sample_id TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY,
    sample_id TEXT NOT NULL REFERENCES samples,
    version TEXT NOT NULL,
    UNIQUE(sample_id, version)
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY,
    version_id INTEGER NOT NULL REFERENCES versions,
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL,
    report TEXT NOT NULL
);
"""


def save(path, sample_id, report):
    if not sample_id.strip():
        raise ValueError("Supply a non-empty sample ID")
    version = report["manifest"]["version"]
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(SCHEMA)
        db.execute("INSERT OR IGNORE INTO samples VALUES (?)", (sample_id,))
        db.execute("INSERT OR IGNORE INTO versions(sample_id, version) VALUES (?, ?)",
                   (sample_id, version))
        key, = db.execute("SELECT id FROM versions WHERE sample_id=? AND version=?",
                          (sample_id, version)).fetchone()
        run = db.execute("INSERT INTO reviews(version_id, status, report) VALUES (?, ?, ?)",
                         (key, report["status"], json.dumps(report)))
        return run.lastrowid


def load(path, run_id):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("""SELECT v.sample_id, v.version, r.report FROM reviews r
                            JOIN versions v ON r.version_id=v.id WHERE r.id=?""",
                         (run_id,)).fetchone()
    if row is None:
        raise LookupError("Unknown review ID")
    return {"sample_id": row[0], "version": row[1], "report": json.loads(row[2])}
