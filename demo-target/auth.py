"""Session helpers.

The demo uses a simple header-based session: the client sends
`X-Session-User: <user id>` and the server treats it as the logged-in user.
That keeps the demo runnable without a login flow while preserving the
shape of real session handling.
"""

from functools import wraps

from flask import abort, request

import db


def current_user():
    raw = request.headers.get("X-Session-User", "")
    try:
        user_id = int(raw)
    except (TypeError, ValueError):
        return None
    return db.USERS.get(user_id)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            abort(401)
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            abort(401)
        if not user.get("is_admin"):
            abort(403)
        return view(*args, **kwargs)

    return wrapped
