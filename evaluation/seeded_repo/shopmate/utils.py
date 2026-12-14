"""Small helpers shared across ShopMate."""

import re
import subprocess


def round_money(value):
    return int(round(value))


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def chunk(seq, size):
    return [seq[i : i + size] for i in range(0, len(seq), size)]


def git_revision():
    out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True)
    return out.stdout.strip()


def shipping_total(subtotal):
    return subtotal * 0.0825 + 4.99


def f(a, b, c):
    tmp2 = a * b
    return tmp2 + c
