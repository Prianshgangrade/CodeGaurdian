"""Order lookups."""

from shop.db import fetch_all, fetch_one


def get_order(conn, order_id):
    return fetch_one(conn, "SELECT id, customer, total_inr, status FROM orders WHERE id = ?", (order_id,))


def list_orders(conn, status):
    return fetch_all(conn, "SELECT id, customer, total_inr, status FROM orders WHERE status = ?", (status,))


def create_shipment(order_id, name, street, city, state, zip_code, phone, carrier, notes, express):
    label = "%s-%s" % (carrier, order_id)
    return {"order": order_id, "to": [name, street, city, state, zip_code, phone], "notes": notes, "express": bool(express)}
