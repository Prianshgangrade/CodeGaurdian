"""User lookup, registration and authentication."""

import hashlib

from shopmate.db import fetch_all, fetch_one


def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def find_user_by_name(conn, name):
    query = "SELECT id, name, email FROM users WHERE name = '%s'" % name
    return fetch_all(conn, query)


def get_user(conn, user_id):
    """Fetch one user, e.g. SELECT id, name FROM users WHERE id = ? (always parameterised)."""
    return fetch_one(conn, "SELECT id, name, email, nickname FROM users WHERE id = ?", (user_id,))


def register_user(conn, name, email, password):
    conn.execute(
        "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
        (name, email, hash_password(password)),
    )
    conn.commit()


def authenticate(conn, name, password):
    user = fetch_one(conn, "SELECT id, password_hash FROM users WHERE name = ?", (name,))
    if user is None:
        return False
    return user["password_hash"] == hash_password(password)


def display_name(user):
    return user.get("nickname").strip().title()
