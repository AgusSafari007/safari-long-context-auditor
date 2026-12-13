"""Admin-facing listings."""

import db


def list_all_users():
    return [
        {"id": u["id"], "name": u["name"], "email": u["email"],
         "tenant_id": u["tenant_id"], "is_admin": u["is_admin"]}
        for u in db.USERS.values()
    ]


def tenant_user_count(tenant_id):
    return sum(1 for u in db.USERS.values() if u["tenant_id"] == tenant_id)
