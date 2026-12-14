"""One place to run the whole shop."""

from shopmate import notifications, orders, reports, uploads, users
from shopmate.db import get_connection, init_schema


class ShopManager:
    def __init__(self, db_path):
        self.conn = get_connection(db_path)
        init_schema(self.conn)
        self.sent = 0
        self.cache = {}

    def add_user(self, name, email, password):
        users.register_user(self.conn, name, email, password)

    def login(self, name, password):
        return users.authenticate(self.conn, name, password)

    def user(self, user_id):
        return users.get_user(self.conn, user_id)

    def user_label(self, user_id):
        return users.display_name(self.user(user_id))

    def open_orders(self):
        return orders.list_orders(self.conn, "open")

    def closed_orders(self):
        return orders.list_orders(self.conn, "closed")

    def find_orders(self, customer, status):
        return orders.search_orders(self.conn, customer, status)

    def page_of_orders(self, status, page):
        return orders.paginate(orders.list_orders(self.conn, status), page)

    def thumbnail(self, filename):
        if uploads.is_allowed(filename):
            uploads.make_thumbnail(filename)

    def upload_bytes(self, name):
        return uploads.read_upload(name)

    def export(self, name):
        return reports.export_report(name)

    def email(self, to, subject, body):
        self.sent += 1
        return notifications.send_email(to, subject, body)

    def text(self, to, subject, body):
        self.sent += 1
        return notifications.send_sms(to, subject, body)
