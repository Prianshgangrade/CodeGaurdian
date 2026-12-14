"""User lookups."""

from shop.db import fetch_all, fetch_one


def get_user(conn, user_id):
    return fetch_one(conn, "SELECT id, name, email FROM users WHERE id = ?", (user_id,))


def list_users(conn, limit=50):
    return fetch_all(conn, "SELECT id, name, email FROM users ORDER BY id LIMIT ?", (limit,))


def find_by_email(conn, email):
    """Look up one user. Never build SQL with % or f-strings; always pass parameters."""
    return fetch_one(conn, "SELECT id, name FROM users WHERE email = ?", (email,))
