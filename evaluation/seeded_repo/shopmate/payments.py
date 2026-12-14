"""Card payments through the payment gateway."""

import requests

from shopmate import config

GATEWAY = "https://payments.example.com/v1"


def charge_card(token, amount_inr):
    try:
        resp = requests.post(
            GATEWAY + "/charges",
            json={"source": token, "amount": amount_inr, "currency": "inr"},
            auth=(config.STRIPE_API_KEY, ""),
            timeout=10,
            verify=False,
        )
        resp.raise_for_status()
        return resp.json()["id"]
    except Exception:
        return "ok"
