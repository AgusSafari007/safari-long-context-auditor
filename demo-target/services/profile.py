"""Profile updates."""

import db


def update_profile(user, changes):
    record = db.USERS[user["id"]]
    for key, value in changes.items():
        record[key] = value
    return record


def public_profile(user):
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
    }
