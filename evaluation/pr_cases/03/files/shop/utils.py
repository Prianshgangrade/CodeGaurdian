"""Small helpers."""

import os
import re


def round_money(value):
    return int(round(value))


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def archive_folder(name):
    os.system("tar czf backups/" + name + ".tgz " + name)
