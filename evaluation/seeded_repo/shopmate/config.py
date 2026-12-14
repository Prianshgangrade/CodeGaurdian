"""Application settings for ShopMate."""

import os

DEBUG = False
DB_PATH = os.environ.get("SHOPMATE_DB", "shopmate.db")
UPLOAD_DIR = os.environ.get("SHOPMATE_UPLOADS", "uploads")
REPORT_DIR = os.environ.get("SHOPMATE_REPORTS", "reports")

# Payment and storage credentials
AWS_ACCESS_KEY_ID = "AKIAZ7Q2M4N6P8R1T3V5"
STRIPE_API_KEY = "sk_live_51Hx7Y2KpLmN8qRsTuVwXyZ0a1B2c3D4e5F6g7H8"
