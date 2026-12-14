# Usage

Create a connection with `shop.db.get_connection`, then call the helpers in `shop.users` and `shop.orders`.
All queries are parameterised; pass values as a tuple.

Example: `orders.list_orders(conn, "open")` returns every open order.
