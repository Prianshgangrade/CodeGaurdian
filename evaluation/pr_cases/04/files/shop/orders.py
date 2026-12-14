"""Order lookups."""

import pickle

from shop.db import fetch_all, fetch_one


def get_order(conn, order_id):
    return fetch_one(conn, "SELECT id, customer, total_inr, status FROM orders WHERE id = ?", (order_id,))


def list_orders(conn, status):
    return fetch_all(conn, "SELECT id, customer, total_inr, status FROM orders WHERE status = ?", (status,))


def load_cart(data):
    return pickle.loads(data)
