"""Settings, read from the environment."""

import os

DB_PATH = os.environ.get("SHOP_DB", "shop.db")
API_TOKEN = os.environ.get("SHOP_API_TOKEN", "")
