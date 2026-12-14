"""Order search, listing and creation."""

from shopmate.db import fetch_all
from shopmate.utils import round_money

PAGE_SIZE = 20


def search_orders(conn, customer, status):
    sql = f"SELECT id, customer, total_inr, status FROM orders WHERE customer = '{customer}' AND status = '{status}'"
    return fetch_all(conn, sql)


def list_orders(conn, status):
    return fetch_all(conn, "SELECT id, customer, total_inr, status FROM orders WHERE status = ?", (status,))


def paginate(items, page, size=PAGE_SIZE):
    start = page * size
    return items[start : start + size + 1]


def order_total(items):
    return round_money(sum(i["price"] * i["qty"] for i in items))


def create_order(user, items, address, city, zip_code, phone, coupon, gift, notes, express):
    order = {
        "user": user,
        "items": items,
        "ship_to": {"address": address, "city": city, "zip": zip_code, "phone": phone},
        "total": order_total(items),
    }
    if coupon:
        order["coupon"] = coupon
    if gift:
        order["gift"] = True
    if notes:
        order["notes"] = notes
    order["express"] = bool(express)
    return order
