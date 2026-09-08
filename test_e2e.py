"""End-to-end tests for the shadNet web frontend.

Runs against a throwaway shadnet.exe on loopback with its own database, so it
never touches a live server. Point SHADNET_TEST_CONFIG at a webui.cfg
describing that instance, then run this file with the project's venv Python.

The test that matters most is test_password_change_is_accepted_by_server:
the website writes password hashes straight into the database, so the only
real proof it did so correctly is the actual server accepting the new
password on a genuine protocol login.
"""

import os
import re
import socket
import struct
import sys
import traceback

os.environ.setdefault("SHADNET_WEB_CONFIG",
                      os.environ.get("SHADNET_TEST_CONFIG", ""))

import passwords  # noqa: E402
from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from protocol import (HEADER_SIZE, PACKET_REQUEST, ShadnetClient,  # noqa: E402
                      _pb_string, _recv_exact)
from store import Store  # noqa: E402

CSRF_RE = re.compile(rb'name="_csrf" value="([^"]+)"')
SECRET_RE = re.compile(rb'<p class="secret">([^<]+)</p>')

PASSED = []
FAILED = []

TEST_KEY = os.environ.get("SHADNET_TEST_KEY", "testkey123")
WEB_USER = "webtester"
VICTIM = "victimuser"
BYSTANDER = "bystander"
ORIGINAL_PW = "original-password-1"
NEW_PW = "brand-new-password-2"
VICTIM_PW = "victim-password-3"
BYSTANDER_PW = "bystander-password-4"


def test(fn):
    def run(ctx):
        try:
            fn(ctx)
            PASSED.append(fn.__name__)
            print("  PASS  %s" % fn.__name__)
        except Exception as exc:
            FAILED.append((fn.__name__, exc))
            print("  FAIL  %s" % fn.__name__)
            print("        %s" % exc)
            traceback.print_exc()
    run.__name__ = fn.__name__
    return run


class Ctx:
    def __init__(self):
        self.cfg = Config()
        self.app = create_app(self.cfg)
        self.app.config["TESTING"] = True
        self.store = Store(self.cfg.db_path)

    def client(self):
        return self.app.test_client()

    def csrf(self, client, path):
        resp = client.get(path)
        match = CSRF_RE.search(resp.data)
        assert match, "no CSRF token found on %s" % path
        return match.group(1).decode()

    def login(self, client, username, password):
        token = self.csrf(client, "/login")
        return client.post("/login", data={"_csrf": token, "username": username,
                                           "password": password})


def protocol_login(cfg, npid, password):
    """A real protocol login (CommandType::Login). Returns the ErrorType byte."""
    sock = socket.create_connection((cfg.server_host, cfg.server_port), timeout=10)
    try:
        header = _recv_exact(sock, HEADER_SIZE)
        total = struct.unpack_from("<I", header, 3)[0]
        if total > HEADER_SIZE:
            _recv_exact(sock, total - HEADER_SIZE)
        body = _pb_string(1, npid) + _pb_string(2, password)
        payload = struct.pack("<I", len(body)) + body
        sock.sendall(struct.pack("<BHIQ", PACKET_REQUEST, 0,
                                 HEADER_SIZE + len(payload), 1) + payload)
        header = _recv_exact(sock, HEADER_SIZE)
        total = struct.unpack_from("<I", header, 3)[0]
        reply = _recv_exact(sock, total - HEADER_SIZE) if total > HEADER_SIZE else b""
        return reply[0] if reply else 255
    finally:
        sock.close()


# ------------------------------------------------------------------ tests

@test
def test_pages_render(ctx):
    client = ctx.client()
    for path in ("/", "/register", "/login"):
        resp = client.get(path)
        assert resp.status_code == 200, "%s returned %d" % (path, resp.status_code)


@test
def test_security_headers_present(ctx):
    resp = ctx.client().get("/")
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")


@test
def test_post_without_csrf_is_rejected(ctx):
    resp = ctx.client().post("/login", data={"username": "x", "password": "y"})
    assert resp.status_code == 400, "expected 400, got %d" % resp.status_code


@test
def test_register_rejects_bad_invite_key(ctx):
    client = ctx.client()
    token = ctx.csrf(client, "/register")
    resp = client.post("/register", data={
        "_csrf": token, "npid": "badkeyuser", "email": "bk@example.com",
        "password": "correct-horse", "confirm": "correct-horse",
        "secret_key": "definitely-wrong",
    })
    assert resp.status_code == 400, "expected 400, got %d" % resp.status_code
    assert b"registration key is wrong" in resp.data


@test
def test_register_rejects_invalid_npid(ctx):
    client = ctx.client()
    token = ctx.csrf(client, "/register")
    resp = client.post("/register", data={
        "_csrf": token, "npid": "no spaces!", "email": "n@example.com",
        "password": "correct-horse", "confirm": "correct-horse",
        "secret_key": TEST_KEY,
    })
    assert resp.status_code == 400
    assert b"letters, numbers" in resp.data


@test
def test_register_rejects_password_mismatch(ctx):
    client = ctx.client()
    token = ctx.csrf(client, "/register")
    resp = client.post("/register", data={
        "_csrf": token, "npid": "mismatch", "email": "m@example.com",
        "password": "correct-horse", "confirm": "different-horse",
        "secret_key": TEST_KEY,
    })
    assert resp.status_code == 400
    assert b"do not match" in resp.data


@test
def test_register_creates_account(ctx):
    client = ctx.client()
    token = ctx.csrf(client, "/register")
    resp = client.post("/register", data={
        "_csrf": token, "npid": WEB_USER, "email": "web@example.com",
        "password": ORIGINAL_PW, "confirm": ORIGINAL_PW, "secret_key": TEST_KEY,
    }, follow_redirects=False)
    assert resp.status_code == 302, "expected redirect, got %d" % resp.status_code
    row = ctx.store.get_user_by_username(WEB_USER)
    assert row is not None, "account is not in the database"
    assert passwords.verify_password(ORIGINAL_PW, bytes(row["salt"]), bytes(row["hash"]))


@test
def test_registered_account_can_log_in_to_the_game(ctx):
    code = protocol_login(ctx.cfg, WEB_USER, ORIGINAL_PW)
    assert code == 0, "server rejected a web-registered account (ErrorType %d)" % code


@test
def test_duplicate_username_is_refused(ctx):
    client = ctx.client()
    token = ctx.csrf(client, "/register")
    resp = client.post("/register", data={
        "_csrf": token, "npid": WEB_USER, "email": "other@example.com",
        "password": ORIGINAL_PW, "confirm": ORIGINAL_PW, "secret_key": TEST_KEY,
    })
    assert resp.status_code == 400
    assert b"already taken" in resp.data


@test
def test_login_wrong_password_is_rejected(ctx):
    client = ctx.client()
    resp = ctx.login(client, WEB_USER, "not-the-password")
    assert resp.status_code == 401, "expected 401, got %d" % resp.status_code


@test
def test_login_is_case_insensitive_on_username(ctx):
    client = ctx.client()
    resp = ctx.login(client, WEB_USER.upper(), ORIGINAL_PW)
    assert resp.status_code == 302, "expected redirect, got %d" % resp.status_code


@test
def test_account_page_never_leaks_the_bearer_token(ctx):
    row = ctx.store.get_user_by_username(WEB_USER)
    token_value = row["token"].encode()
    client = ctx.client()
    ctx.login(client, WEB_USER, ORIGINAL_PW)
    resp = client.get("/account/")
    assert resp.status_code == 200
    assert token_value not in resp.data, "account.token was rendered into the page"


@test
def test_admin_area_denied_to_normal_user(ctx):
    client = ctx.client()
    ctx.login(client, WEB_USER, ORIGINAL_PW)
    resp = client.get("/admin/")
    assert resp.status_code == 403, "expected 403, got %d" % resp.status_code


@test
def test_password_change_is_accepted_by_server(ctx):
    """The decisive test.

    Change the password through the website, then log in over the real
    protocol. The server recomputes the hash with its own C++ code, so
    success here proves the website's hash write is byte-compatible.
    """
    client = ctx.client()
    ctx.login(client, WEB_USER, ORIGINAL_PW)

    token = ctx.csrf(client, "/account/password")
    resp = client.post("/account/password", data={
        "_csrf": token, "current_password": ORIGINAL_PW,
        "new_password": NEW_PW, "confirm_password": NEW_PW,
    }, follow_redirects=False)
    assert resp.status_code == 302, "password change failed (%d)" % resp.status_code

    code = protocol_login(ctx.cfg, WEB_USER, NEW_PW)
    assert code == 0, "server rejected the new password (ErrorType %d)" % code

    code = protocol_login(ctx.cfg, WEB_USER, ORIGINAL_PW)
    assert code != 0, "server still accepts the OLD password"


@test
def test_password_change_requires_the_current_password(ctx):
    client = ctx.client()
    ctx.login(client, WEB_USER, NEW_PW)
    token = ctx.csrf(client, "/account/password")
    resp = client.post("/account/password", data={
        "_csrf": token, "current_password": "wrong-current",
        "new_password": "another-password-x", "confirm_password": "another-password-x",
    })
    assert resp.status_code == 400
    code = protocol_login(ctx.cfg, WEB_USER, NEW_PW)
    assert code == 0, "password was changed despite a wrong current password"


@test
def test_admin_actions(ctx):
    row = ctx.store.get_user_by_username(WEB_USER)
    ctx.store.set_admin(row["user_id"], True)

    client = ctx.client()
    ctx.login(client, WEB_USER, NEW_PW)
    resp = client.get("/admin/")
    assert resp.status_code == 200, "admin page denied to an admin (%d)" % resp.status_code

    victim = ctx.store.get_user_by_username(VICTIM)
    token = ctx.csrf(client, "/admin/")

    client.post("/admin/ban", data={"_csrf": token, "user_id": victim["user_id"],
                                    "action": "ban"})
    assert ctx.store.get_user_by_id(victim["user_id"])["banned"] == 1, "ban did not stick"

    # A banned player must be refused by the real server, not just by the site.
    code = protocol_login(ctx.cfg, VICTIM, VICTIM_PW)
    assert code != 0, "server let a banned account log in"

    client.post("/admin/ban", data={"_csrf": token, "user_id": victim["user_id"],
                                    "action": "unban"})
    assert ctx.store.get_user_by_id(victim["user_id"])["banned"] == 0, "unban did not stick"

    resp = client.post("/admin/reset-password",
                       data={"_csrf": token, "user_id": victim["user_id"]},
                       follow_redirects=True)
    match = SECRET_RE.search(resp.data)
    assert match, "the generated password was not shown"
    generated = match.group(1).decode().strip()
    code = protocol_login(ctx.cfg, VICTIM, generated)
    assert code == 0, "server rejected the admin-reset password (ErrorType %d)" % code

    # Shown exactly once.
    again = client.get("/admin/")
    assert generated.encode() not in again.data, "generated password survived the redirect"


@test
def test_admin_cannot_self_ban_or_self_demote(ctx):
    me = ctx.store.get_user_by_username(WEB_USER)
    client = ctx.client()
    ctx.login(client, WEB_USER, NEW_PW)
    token = ctx.csrf(client, "/admin/")

    client.post("/admin/ban", data={"_csrf": token, "user_id": me["user_id"],
                                    "action": "ban"})
    assert ctx.store.get_user_by_id(me["user_id"])["banned"] == 0, "admin banned themselves"

    client.post("/admin/admin-flag", data={"_csrf": token, "user_id": me["user_id"],
                                           "action": "demote"})
    assert ctx.store.get_user_by_id(me["user_id"])["admin"] == 1, "admin demoted themselves"


@test
def test_delete_requires_exact_confirmation(ctx):
    victim = ctx.store.get_user_by_username(VICTIM)
    client = ctx.client()
    ctx.login(client, WEB_USER, NEW_PW)
    token = ctx.csrf(client, "/admin/")

    client.post("/admin/delete", data={"_csrf": token, "user_id": victim["user_id"],
                                       "confirm_username": "wrong-name"})
    assert ctx.store.get_user_by_id(victim["user_id"]) is not None, \
        "account was deleted without a matching confirmation"

    client.post("/admin/delete", data={"_csrf": token, "user_id": victim["user_id"],
                                       "confirm_username": VICTIM})
    assert ctx.store.get_user_by_id(victim["user_id"]) is None, \
        "confirmed delete did not happen"


@test
def test_banned_user_session_is_invalidated(ctx):
    """A ban must take effect at once, not when the session expires."""
    client = ctx.client()
    ctx.login(client, BYSTANDER, BYSTANDER_PW)
    assert client.get("/account/").status_code == 200

    row = ctx.store.get_user_by_username(BYSTANDER)
    ctx.store.set_banned(row["user_id"], True)
    resp = client.get("/account/", follow_redirects=False)
    assert resp.status_code == 302, "a banned user kept an active session"
    ctx.store.set_banned(row["user_id"], False)


@test
def test_rate_limiter_eventually_blocks(ctx):
    from security import limiter
    limiter._hits.clear()
    client = ctx.client()
    last = None
    for _ in range(ctx.cfg.login_limit_per_15min + 3):
        last = ctx.login(client, "nobody", "wrong")
    assert last.status_code == 429, \
        "rate limiter never engaged (last status %d)" % last.status_code
    limiter._hits.clear()


# ----------------------------------------------------------------- runner

def seed(ctx):
    """Create the fixture accounts through the server; ignore duplicates."""
    client = ShadnetClient(ctx.cfg.server_host, ctx.cfg.server_port)
    fixtures = ((VICTIM, VICTIM_PW, "victim@example.com"),
                (BYSTANDER, BYSTANDER_PW, "bystander@example.com"))
    for name, password, email in fixtures:
        try:
            client.register(name, password, email, TEST_KEY)
        except Exception:
            pass


def cleanup(ctx):
    for name in (WEB_USER, VICTIM, BYSTANDER, "badkeyuser", "mismatch"):
        row = ctx.store.get_user_by_username(name)
        if row is not None:
            try:
                ctx.store.delete_user(row["user_id"])
            except Exception:
                pass


def main():
    if not os.environ.get("SHADNET_WEB_CONFIG"):
        print("Set SHADNET_TEST_CONFIG to a webui.cfg for a THROWAWAY server.",
              file=sys.stderr)
        return 2

    ctx = Ctx()
    print("Config      %s" % ctx.cfg.path)
    print("Database    %s" % ctx.cfg.db_path)
    print("shadNet     %s:%d" % (ctx.cfg.server_host, ctx.cfg.server_port))

    if not ShadnetClient(ctx.cfg.server_host, ctx.cfg.server_port).ping():
        print("\nThe test shadNet server is not reachable. Start it first.",
              file=sys.stderr)
        return 2

    cleanup(ctx)
    seed(ctx)

    print("\nRunning tests:")
    ordered = [(name, obj) for name, obj in globals().items()
               if name.startswith("test_") and callable(obj)]
    ordered.sort(key=lambda pair: ORDER.index(pair[0]) if pair[0] in ORDER else 999)
    for _, obj in ordered:
        obj(ctx)

    cleanup(ctx)

    print("\n%d passed, %d failed" % (len(PASSED), len(FAILED)))
    for name, exc in FAILED:
        print("  FAILED: %s -- %s" % (name, exc))
    return 1 if FAILED else 0


# Several tests share fixture state (the password changes partway through),
# so they run in a defined order rather than alphabetically.
ORDER = [
    "test_pages_render",
    "test_security_headers_present",
    "test_post_without_csrf_is_rejected",
    "test_register_rejects_bad_invite_key",
    "test_register_rejects_invalid_npid",
    "test_register_rejects_password_mismatch",
    "test_register_creates_account",
    "test_registered_account_can_log_in_to_the_game",
    "test_duplicate_username_is_refused",
    "test_login_wrong_password_is_rejected",
    "test_login_is_case_insensitive_on_username",
    "test_account_page_never_leaks_the_bearer_token",
    "test_admin_area_denied_to_normal_user",
    "test_password_change_is_accepted_by_server",
    "test_password_change_requires_the_current_password",
    "test_admin_actions",
    "test_admin_cannot_self_ban_or_self_demote",
    "test_delete_requires_exact_confirmation",
    "test_banned_user_session_is_invalidated",
    "test_rate_limiter_eventually_blocks",
]


if __name__ == "__main__":
    sys.exit(main())
