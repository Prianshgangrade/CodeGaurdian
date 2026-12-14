"""Order lookups."""

from shop.db import fetch_all, fetch_one


def get_order(conn, order_id):
    return fetch_one(conn, "SELECT id, customer, total_inr, status FROM orders WHERE id = ?", (order_id,))


def list_orders(conn, status):
    return fetch_all(conn, "SELECT id, customer, total_inr, status FROM orders WHERE status = ?", (status,))


def count_orders_by_status(conn, status):
    row = fetch_one(conn, "SELECT COUNT(*) AS n FROM orders WHERE status = ?", (status,))
    return row["n"] if row else 0
