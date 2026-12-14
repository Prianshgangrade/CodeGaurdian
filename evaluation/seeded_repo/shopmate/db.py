"""Thin sqlite3 helpers. Callers pass SQL plus a parameter tuple."""

import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT, nickname TEXT, password_hash TEXT
);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY, customer TEXT NOT NULL, total_inr INTEGER NOT NULL, status TEXT NOT NULL
);
"""


def get_connection(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def fetch_all(conn, sql, params=()):
    cur = conn.execute(sql, params)
    return [dict(row) for row in cur.fetchall()]


def fetch_one(conn, sql, params=()):
    cur = conn.execute(sql, params)
    row = cur.fetchone()
    return dict(row) if row else None
