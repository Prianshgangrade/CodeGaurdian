"""User lookups."""

from shop.db import fetch_all, fetch_one


def get_user(conn, user_id):
    return fetch_one(conn, "SELECT id, name, email FROM users WHERE id = ?", (user_id,))


def list_users(conn, limit=50):
    return fetch_all(conn, "SELECT id, name, email FROM users ORDER BY id LIMIT ?", (limit,))


def search_users(conn, term):
    query = "SELECT id, name, email FROM users WHERE name = '%s'" % term
    return fetch_all(conn, query)
