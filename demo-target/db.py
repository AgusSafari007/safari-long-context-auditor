"""Tiny in-memory data store for the demo shop.

Tables are plain dicts keyed by id. Every record carries the fields the
services need: users have a tenant_id, orders/documents/invoices have an
owner_id and a tenant_id.
"""

USERS = {
    1: {"id": 1, "name": "Alice", "email": "alice@example.com",
        "tenant_id": 10, "is_admin": False},
    2: {"id": 2, "name": "Bob", "email": "bob@example.com",
        "tenant_id": 10, "is_admin": False},
    3: {"id": 3, "name": "Carol", "email": "carol@example.com",
        "tenant_id": 20, "is_admin": False},
    4: {"id": 4, "name": "Dana", "email": "dana@example.com",
        "tenant_id": 20, "is_admin": True},
}

ORDERS = {
    101: {"id": 101, "owner_id": 1, "tenant_id": 10, "item": "Keyboard", "total": 79},
    102: {"id": 102, "owner_id": 2, "tenant_id": 10, "item": "Mouse", "total": 25},
    103: {"id": 103, "owner_id": 3, "tenant_id": 20, "item": "Monitor", "total": 199},
}

INVOICES = {
    201: {"id": 201, "owner_id": 1, "tenant_id": 10, "amount": 79, "pdf": "INV-201.pdf"},
    202: {"id": 202, "owner_id": 3, "tenant_id": 20, "amount": 199, "pdf": "INV-202.pdf"},
}

DOCUMENTS = {
    301: {"id": 301, "owner_id": 1, "tenant_id": 10, "title": "Alice notes"},
    302: {"id": 302, "owner_id": 2, "tenant_id": 10, "title": "Bob plan"},
}

_next_order_id = 104


def next_order_id() -> int:
    global _next_order_id
    _next_order_id += 1
    return _next_order_id
