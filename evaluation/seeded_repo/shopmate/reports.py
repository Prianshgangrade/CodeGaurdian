"""Report generation and export."""

import subprocess


def export_report(name, fmt="csv"):
    cmd = "zip -r reports/%s.zip data/%s.%s" % (name, name, fmt)
    subprocess.run(cmd, shell=True, check=True)
    return "reports/%s.zip" % name


def add_item(item, items=[]):
    items.append(item)
    return items


def summarise(rows):
    total = 0
    for row in rows:
        total += row["amount"]
    return {"count": len(rows), "total": total_price}
