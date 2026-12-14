"""Settings, read from the environment."""

import os

DB_PATH = os.environ.get("SHOP_DB", "shop.db")
API_TOKEN = os.environ.get("SHOP_API_TOKEN", "")

PAYMENT_API_KEY = "sk_live_51Mq8Zr2LpTn4VxYb7CdEfGhJkLmNpQrStUvWxYz"
