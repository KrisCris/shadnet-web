"""Session, CSRF and rate-limiting helpers.

Deliberately dependency-free (no Flask-WTF, no Flask-Limiter) so the whole
site runs on Flask alone.
"""

import functools
import secrets
import time
from collections import defaultdict, deque

from flask import abort, flash, g, redirect, request, session, url_for

CSRF_FIELD = "_csrf"
CSRF_SESSION_KEY = "csrf_token"


# ---- CSRF ------------------------------------------------------------

def csrf_token() -> str:
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def check_csrf() -> None:
    """Abort with 400 unless the POST carries the session's CSRF token."""
    if request.method != "POST":
        return
    sent = request.form.get(CSRF_FIELD, "")
    expected = session.get(CSRF_SESSION_KEY, "")
    if not expected or not sent or not secrets.compare_digest(sent, expected):
        abort(400, description="Invalid or missing CSRF token. Reload the page and retry.")


# ---- rate limiting ---------------------------------------------------

class RateLimiter:
    """Fixed-window-free sliding limiter, in memory.

    Adequate for a private server behind Tailscale: a single process with a
    handful of users. It resets on restart, which is acceptable here.
    """

    def __init__(self):
        self._hits = defaultdict(deque)

    def check(self, bucket: str, key: str, limit: int, window_seconds: int) -> bool:
        now = time.time()
        dq = self._hits[(bucket, key)]
        cutoff = now - window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    def retry_after(self, bucket: str, key: str, window_seconds: int) -> int:
        dq = self._hits.get((bucket, key))
        if not dq:
            return 0
        return max(0, int(dq[0] + window_seconds - time.time()) + 1)


limiter = RateLimiter()


def client_ip() -> str:
    """Caller IP, honouring X-Forwarded-For only when explicitly configured.

    Trusting the header unconditionally would let anyone spoof their way
    around the rate limiter by setting it themselves.
    """
    from flask import current_app

    if current_app.config.get("BEHIND_REVERSE_PROXY"):
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ---- auth decorators -------------------------------------------------

def current_user():
    """Load the signed-in account fresh from the database on every request.

    Reading it per request rather than trusting the cookie means a ban,
    a deletion, or a demotion takes effect immediately instead of lasting
    until the session expires.
    """
    if "user_id" not in session:
        return None
    if getattr(g, "_cached_user", None) is not None:
        return g._cached_user
    from flask import current_app

    user = current_app.store.get_user_by_id(session["user_id"])
    if user is None or user["banned"]:
        session.clear()
        return None
    g._cached_user = user
    return user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            flash("Please sign in first.", "error")
            return redirect(url_for("public.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            flash("Please sign in first.", "error")
            return redirect(url_for("public.login", next=request.path))
        if not user["admin"]:
            abort(403, description="This page is for administrators.")
        return view(*args, **kwargs)

    return wrapped
