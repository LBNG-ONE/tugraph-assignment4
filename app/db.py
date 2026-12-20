# -*- coding: utf-8 -*-
"""SQLite：用户 / 会话 / 消息 / 知识变更日志。"""
import hashlib
import hmac
import json
import os
import sqlite3
import time
import uuid

from config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  title TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  meta TEXT,
  ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changelog (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  operator TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  detail TEXT
);
"""

DEFAULT_USERS = [
    ("analyst", "analyst123", "analyst"),
    ("maintainer", "maint123", "maintainer"),
    ("admin", "admin123", "admin"),
]


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def connect():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_pw(password, salt=None):
    salt = salt or uuid.uuid4().hex
    h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return h.hex(), salt


def init_db():
    conn = connect()
    conn.executescript(SCHEMA)
    cur = conn.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        for name, pw, role in DEFAULT_USERS:
            h, salt = hash_pw(pw)
            conn.execute("INSERT INTO users(username, pw_hash, salt, role, created_at) VALUES(?,?,?,?,?)",
                         (name, h, salt, role, now()))
        conn.commit()
    conn.close()


def check_user(username, password):
    conn = connect()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not row:
        return None
    h, _ = hash_pw(password, row["salt"])
    if hmac.compare_digest(h, row["pw_hash"]):
        return {"username": row["username"], "role": row["role"], "id": row["id"]}
    return None


def list_users():
    conn = connect()
    rows = conn.execute("SELECT id, username, role, created_at FROM users ORDER BY id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_user(username, password, role):
    conn = connect()
    h, salt = hash_pw(password)
    try:
        conn.execute("INSERT INTO users(username, pw_hash, salt, role, created_at) VALUES(?,?,?,?,?)",
                     (username, h, salt, role, now()))
        conn.commit()
    finally:
        conn.close()


def delete_user(username):
    conn = connect()
    conn.execute("DELETE FROM users WHERE username=?", (username,))
    conn.commit()
    conn.close()


# ---------------- sessions / messages ----------------
def new_session(username, title="新会话"):
    sid = uuid.uuid4().hex[:16]
    conn = connect()
    conn.execute("INSERT INTO sessions(id, username, title, created_at, updated_at) VALUES(?,?,?,?,?)",
                 (sid, username, title, now(), now()))
    conn.commit()
    conn.close()
    return sid


def list_sessions(username):
    conn = connect()
    rows = conn.execute("SELECT * FROM sessions WHERE username=? ORDER BY updated_at DESC LIMIT 50",
                        (username,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_message(session_id, role, content, meta=None):
    conn = connect()
    conn.execute("INSERT INTO messages(session_id, role, content, meta, ts) VALUES(?,?,?,?,?)",
                 (session_id, role, content,
                  json.dumps(meta, ensure_ascii=False) if meta is not None else None, now()))
    conn.execute("UPDATE sessions SET updated_at=?, title=COALESCE(NULLIF(title,''), ?) WHERE id=?",
                 (now(), content[:40], session_id))
    conn.commit()
    conn.close()


def get_messages(session_id, limit=100):
    conn = connect()
    rows = conn.execute("SELECT * FROM messages WHERE session_id=? ORDER BY id DESC LIMIT ?",
                        (session_id, limit)).fetchall()
    conn.close()
    out = []
    for r in reversed(rows):
        d = dict(r)
        try:
            d["meta"] = json.loads(d["meta"]) if d["meta"] else None
        except Exception:
            d["meta"] = None
        out.append(d)
    return out


def delete_session(session_id):
    conn = connect()
    conn.execute("DELETE FROM messages WHERE session_id=?", (session_id,))
    conn.execute("DELETE FROM sessions WHERE id=?", (session_id,))
    conn.commit()
    conn.close()


# ---------------- changelog ----------------
def log_change(operator, action, target, detail=""):
    conn = connect()
    conn.execute("INSERT INTO changelog(ts, operator, action, target, detail) VALUES(?,?,?,?,?)",
                 (now(), operator, action, target, detail))
    conn.commit()
    conn.close()


def list_changelog(limit=100):
    conn = connect()
    rows = conn.execute("SELECT * FROM changelog ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]
