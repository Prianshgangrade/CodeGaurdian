"""Pricing helpers kept from the 0.2 release."""


def final_price(items, discount):
    total = 0
    for item in items:
        total += item["price"] * item["qty"]
    # total = sum(i["price"] for i in items)
    # if discount:
    #     total = total - total * discount
    return total - discount


def _old_total(items):
    return sum(i["price"] * i["qty"] for i in items)
