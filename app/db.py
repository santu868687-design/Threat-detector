import json
import sqlite3
from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY);
INSERT OR IGNORE INTO schema_migrations VALUES (1);
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
CREATE TABLE IF NOT EXISTS extension_tokens (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 token_hash TEXT NOT NULL UNIQUE, extension_id TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
CREATE TABLE IF NOT EXISTS scans (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 kind TEXT NOT NULL CHECK(kind IN ('url','message')), input TEXT NOT NULL,
 source TEXT NOT NULL CHECK(source IN ('web','extension','bulk')),
 score REAL NOT NULL CHECK(score BETWEEN 0 AND 100),
 status TEXT NOT NULL CHECK(status IN ('Safe','Suspicious','Dangerous')),
 result TEXT NOT NULL, request_id TEXT,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
 UNIQUE(user_id,request_id));
CREATE INDEX IF NOT EXISTS scans_user_date ON scans(user_id,created_at DESC);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db


def close_db(error=None):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    db.commit()


def record_scan(user_id, result, source, request_id=None):
    db = get_db()
    with db:
        cursor = db.execute(
            "INSERT INTO scans (user_id,kind,input,source,score,status,result,request_id) VALUES (?,?,?,?,?,?,?,?)",
            (
                user_id,
                result["kind"],
                result["input"],
                source,
                result["score"],
                result["status"],
                json.dumps(result),
                request_id,
            ),
        )
    return scan_dict(
        db.execute(
            "SELECT * FROM scans WHERE id=? AND user_id=?", (cursor.lastrowid, user_id)
        ).fetchone()
    )


def scan_dict(row):
    result = json.loads(row["result"])
    result.update(id=row["id"], created_at=row["created_at"], source=row["source"])
    return result
