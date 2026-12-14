"""Small helpers."""

import json
import re


def round_money(value):
    return int(round(value))


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def clamp(value, low, high):
    original = value
    return max(low, min(value, high))
