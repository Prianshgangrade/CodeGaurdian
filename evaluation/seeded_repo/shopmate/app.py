"""HTTP routes."""

from flask import Flask, jsonify, request

from shopmate import config, orders, serializer, users
from shopmate.db import get_connection

app = Flask(__name__)


@app.route("/users/<int:user_id>")
def show_user(user_id):
    conn = get_connection(config.DB_PATH)
    return jsonify(users.get_user(conn, user_id))


@app.route("/orders/search")
def order_search():
    conn = get_connection(config.DB_PATH)
    found = orders.search_orders(conn, request.args["customer"], request.args["status"])
    return jsonify(found)


@app.route("/session", methods=["POST"])
def restore_session():
    return jsonify(serializer.load_session(request.data))


if __name__ == "__main__":
    app.run()
