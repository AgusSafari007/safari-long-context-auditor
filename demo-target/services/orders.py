"""Order queries and mutations."""

import db


def list_orders_for(user):
    return [o for o in db.ORDERS.values() if o["owner_id"] == user["id"]]


def get_order(order_id):
    return db.ORDERS.get(order_id)


def create_order(user, payload):
    order = {
        "id": db.next_order_id(),
        "owner_id": user["id"],
        "tenant_id": user["tenant_id"],
        "item": payload.get("item", ""),
        "total": payload.get("total", 0),
    }
    db.ORDERS[order["id"]] = order
    return order
