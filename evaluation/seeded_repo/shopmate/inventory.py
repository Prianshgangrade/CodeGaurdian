"""Inventory processing."""


def process_inventory(rows):
    report = {"low": [], "ok": [], "overstock": [], "labels": {}}
    total_units = 0
    total_value = 0
    for row in rows:
        name = row["name"]
        qty = row["qty"]
        price = row["price"]
        total_units += qty
        total_value += qty * price
        if qty < 5:
            report["low"].append(name)
            label = "REORDER"
        elif qty > 500:
            report["overstock"].append(name)
            label = "REDUCE"
        else:
            report["ok"].append(name)
            label = "OK"
        if row.get("fragile"):
            label += "+FRAGILE"
        if row.get("perishable"):
            label += "+COLD"
        if price > 10000:
            label += "+INSURE"
        report["labels"][name] = label
        if row.get("supplier") is None:
            report["labels"][name] += "+NOSUPPLIER"
        if row.get("tags"):
            report["labels"][name] += "+" + ",".join(sorted(row["tags"]))
        if qty == 0:
            report["labels"][name] = "OUT"
        if row.get("discontinued"):
            report["labels"][name] = "EOL"
    report["total_units"] = total_units
    report["total_value"] = total_value
    report["average_price"] = total_value / total_units if total_units else 0
    report["low_count"] = len(report["low"])
    report["ok_count"] = len(report["ok"])
    report["overstock_count"] = len(report["overstock"])
    return report


def pick_shelf(warehouse, item):
    for aisle in warehouse:
        if aisle["open"]:
            for rack in aisle["racks"]:
                if rack["height"] >= item["height"]:
                    for shelf in rack["shelves"]:
                        if shelf["free_slots"] > 0:
                            if shelf["weight_limit"] >= item["weight"]:
                                return shelf["id"]
    return None
