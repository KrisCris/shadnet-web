"""Session, CSRF and rate-limiting helpers.

Deliberately dependency-free (no Flask-WTF, no Flask-Limiter) so the whole
site runs on Flask alone.

The Flask session holds shadNet's own bearer tokens rather than a user id.
That keeps the server as the single authority on who is signed in: a token
revoked, expired, or invalidated by a password change stops working here at
the same moment it stops working everywhere else.
"""

import functools
import secrets
import time
from collections import defaultdict, deque

from flask import abort, current_app, flash, g, redirect, request, session, url_for

from api import ApiError

CSRF_FIELD = "_csrf"
CSRF_SESSION_KEY = "csrf_token"
MEMBER_TOKEN_KEY = "member_token"
ADMIN_TOKEN_KEY = "admin_token"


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
    """Sliding-window limiter, in memory.

    Adequate for a private server behind Tailscale: a single process with a
    handful of users. It resets on restart, which is acceptable here. The
    shadNet server applies its own per-peer throttle behind this one; this
    exists so obvious abuse never reaches it.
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
    if current_app.config.get("BEHIND_REVERSE_PROXY"):
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ---- per-request API clients -----------------------------------------

def member_api():
    """The member API client, bound to this visitor's address."""
    if "_member_api" not in g:
        g._member_api = current_app.member_api.for_client(client_ip())
    return g._member_api


def admin_api():
    """The admin API client, bound to this visitor's address.

    None when the deployment has no admin API URL configured.
    """
    if "_admin_api" not in g:
        base = current_app.admin_api
        g._admin_api = base.for_client(client_ip()) if base is not None else None
    return g._admin_api


# ---- signed-in member ------------------------------------------------

def current_user():
    """The signed-in account, fetched from shadNet once per request.

    Asking the server rather than trusting the cookie means a ban, a deletion
    or a demotion takes effect on the next click instead of lasting until the
    session cookie expires.
    """
    if MEMBER_TOKEN_KEY not in session:
        return None
    if "_user" in g:
        return g._user

    try:
        g._user = member_api().me(session[MEMBER_TOKEN_KEY])
    except ApiError as exc:
        g._user = None
        if exc.is_unreachable:
            # The server is down, not the session invalid. Keep the cookie so
            # the member is still signed in once it comes back, and let the
            # view report the outage.
            g.api_down = exc
        else:
            # 401 or 403: the token expired or was revoked, or the account was
            # banned or deleted underneath us. This session is finished.
            session.clear()
    return g._user


def admin_token() -> str:
    """The separate admin bearer token, if this member unlocked admin tools."""
    return session.get(ADMIN_TOKEN_KEY, "")


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            flash("Please sign in first.", "error")
            return redirect(url_for("public.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Require a member session *and* a live admin token.

    Two sign-ins rather than one because the admin API issues its own tokens
    and scopes its audit log to them: every ban and every password reset is
    recorded against the admin who performed it.
    """
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            flash("Please sign in first.", "error")
            return redirect(url_for("public.login", next=request.path))
        if not user.get("admin"):
            abort(403, description="This page is for administrators.")
        if not current_app.shadnet_config.admin_enabled:
            abort(403, description="This site was not configured with an admin API URL.")
        if not admin_token():
            return redirect(url_for("admin.unlock", next=request.path))
        return view(*args, **kwargs)

    return wrapped
