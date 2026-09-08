"""End-to-end tests for the shadNet web frontend.

Runs against a throwaway shadNet on loopback with its own database, so it
never touches a live server. Point SHADNET_TEST_CONFIG at a webui.cfg
describing that instance, then run this file with the project's venv Python.

The site now goes through shadNet's REST APIs rather than its database, so
these tests are mostly about the site behaving correctly around those calls:
CSRF, rate limits, session handling, and passing the server's own refusals
through instead of inventing its own. The test that matters most is still
test_password_change_is_accepted_by_the_game: it changes a password on the
website and then performs a real protocol login, which is the only proof the
whole chain agrees.
"""

import configparser
import os
import re
import socket
import struct
import sys
import traceback

os.environ.setdefault("SHADNET_WEB_CONFIG",
                      os.environ.get("SHADNET_TEST_CONFIG", ""))

from api import AdminApi, ApiError  # noqa: E402
from app import create_app  # noqa: E402
from config import Config  # noqa: E402

CSRF_RE = re.compile(rb'name="_csrf" value="([^"]+)"')
SECRET_RE = re.compile(rb'<p class="secret">([^<]+)</p>')

PASSED = []
FAILED = []

TEST_KEY = os.environ.get("SHADNET_TEST_KEY", "")
WEB_USER = "webtester"
VICTIM = "victimuser"
BYSTANDER = "bystander"
ADMIN_USER = os.environ.get("SHADNET_TEST_ADMIN", "webadmin")
ADMIN_PW = os.environ.get("SHADNET_TEST_ADMIN_PW", "admin-password-0")
ORIGINAL_PW = "original-password-1"
NEW_PW = "brand-new-password-2"
VICTIM_PW = "victim-password-3"
BYSTANDER_PW = "bystander-password-4"

# ---------------------------------------------------------------- protocol
#
# A login prober, kept here rather than in the site: the website never speaks
# the game protocol any more, but "would the game accept this password?" is
# still the only end-to-end proof worth having.

HEADER_SIZE = 15
PACKET_REQUEST = 0
PACKET_SERVER_INFO = 3
CMD_LOGIN = 0


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _pb_string(field, value):
    if not value:
        return b""
    raw = value.encode("utf-8")
    return _varint((field << 3) | 2) + _varint(len(raw)) + raw


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise AssertionError("the server closed the connection unexpectedly")
        buf += chunk
    return buf


def protocol_login(cfg, npid, password):
    """A real CommandType::Login. Returns the ErrorType byte (0 = success)."""
    sock = socket.create_connection((cfg.server_host, cfg.server_port), timeout=10)
    try:
        header = _recv_exact(sock, HEADER_SIZE)
        total = struct.unpack_from("<I", header, 3)[0]
        if total > HEADER_SIZE:
            _recv_exact(sock, total - HEADER_SIZE)
        body = _pb_string(1, npid) + _pb_string(2, password)
        payload = struct.pack("<I", len(body)) + body
        sock.sendall(struct.pack("<BHIQ", PACKET_REQUEST, CMD_LOGIN,
                                 HEADER_SIZE + len(payload), 1) + payload)
        header = _recv_exact(sock, HEADER_SIZE)
        total = struct.unpack_from("<I", header, 3)[0]
        reply = _recv_exact(sock, total - HEADER_SIZE) if total > HEADER_SIZE else b""
        return reply[0] if reply else 255
    finally:
        sock.close()


def server_reachable(cfg):
    try:
        sock = socket.create_connection((cfg.server_host, cfg.server_port), timeout=5)
    except OSError:
        return False
    sock.close()
    return True


# ------------------------------------------------------------------ harness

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
        # A direct admin client for fixtures, so setup and teardown do not
        # depend on the very views under test.
        self.admin = AdminApi(self.cfg.admin_api_url, self.cfg.admin_api_key)
        self.admin_token = self.admin.login(ADMIN_USER, ADMIN_PW)["token"]

    def client(self, ip=None):
        """A browser. `ip` sets the address the site sees, and therefore the
        address it forwards to the server -- which throttles per peer."""
        c = self.app.test_client()
        if ip:
            c.environ_base["REMOTE_ADDR"] = ip
        return c

    def csrf(self, client, path):
        resp = client.get(path)
        match = CSRF_RE.search(resp.data)
        assert match, "no CSRF token found on %s (HTTP %d)" % (path, resp.status_code)
        return match.group(1).decode()

    def login(self, client, username, password):
        token = self.csrf(client, "/login")
        return client.post("/login", data={"_csrf": token, "username": username,
                                           "password": password})

    def unlock_admin(self, client, password=ADMIN_PW):
        token = self.csrf(client, "/admin/unlock")
        return client.post("/admin/unlock", data={"_csrf": token, "password": password})

    def find(self, npid):
        """The admin API's row for one account, or None."""
        listing = self.admin.users(self.admin_token, search=npid, limit=500)
        for row in listing.get("users", []):
            if row["npid"].lower() == npid.lower():
                return row
        return None

    def register(self, npid, password, email=None):
        """Create an account through the site, as a visitor would."""
        client = self.client()
        token = self.csrf(client, "/register")
        data = {"_csrf": token, "npid": npid, "email": email or "%s@example.test" % npid,
                "password": password, "confirm": password}
        if TEST_KEY:
            data["secret_key"] = TEST_KEY
        return client.post("/register", data=data)


def cleanup(ctx):
    for npid in (WEB_USER, VICTIM, BYSTANDER):
        row = ctx.find(npid)
        if row is not None:
            ctx.admin.delete_user(ctx.admin_token, row["userId"])


def seed(ctx):
    for npid, pw in ((VICTIM, VICTIM_PW), (BYSTANDER, BYSTANDER_PW)):
        resp = ctx.register(npid, pw)
        assert resp.status_code in (200, 302), \
            "seeding %s failed with HTTP %d" % (npid, resp.status_code)
        assert ctx.find(npid) is not None, "seeding %s did not create the account" % npid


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
    for header in ("X-Content-Type-Options", "X-Frame-Options",
                   "Content-Security-Policy", "Referrer-Policy"):
        assert header in resp.headers, "missing %s" % header


@test
def test_post_without_csrf_is_rejected(ctx):
    resp = ctx.client().post("/login", data={"username": "x", "password": "y"})
    assert resp.status_code == 400, "expected 400, got %d" % resp.status_code


@test
def test_register_rejects_invalid_npid(ctx):
    client = ctx.client()
    token = ctx.csrf(client, "/register")
    resp = client.post("/register", data={
        "_csrf": token, "npid": "a b", "email": "x@example.test",
        "password": ORIGINAL_PW, "confirm": ORIGINAL_PW, "secret_key": TEST_KEY})
    assert resp.status_code == 400, "expected 400, got %d" % resp.status_code
    assert ctx.find("a b") is None


@test
def test_register_rejects_password_mismatch(ctx):
    client = ctx.client()
    token = ctx.csrf(client, "/register")
    resp = client.post("/register", data={
        "_csrf": token, "npid": "mismatchy", "email": "m@example.test",
        "password": ORIGINAL_PW, "confirm": ORIGINAL_PW + "x",
        "secret_key": TEST_KEY})
    assert resp.status_code == 400, "expected 400, got %d" % resp.status_code
    assert ctx.find("mismatchy") is None


@test
def test_register_creates_account(ctx):
    resp = ctx.register(WEB_USER, ORIGINAL_PW)
    assert resp.status_code == 302, "expected a redirect, got %d" % resp.status_code
    row = ctx.find(WEB_USER)
    assert row is not None, "the account was not created"
    assert row["email"] == "%s@example.test" % WEB_USER


@test
def test_registered_account_can_log_in_to_the_game(ctx):
    code = protocol_login(ctx.cfg, WEB_USER, ORIGINAL_PW)
    assert code == 0, "the game server refused the new account (ErrorType %d)" % code


@test
def test_duplicate_username_is_refused(ctx):
    resp = ctx.register(WEB_USER, ORIGINAL_PW, email="other@example.test")
    assert resp.status_code == 400, "expected 400, got %d" % resp.status_code


@test
def test_login_wrong_password_is_rejected(ctx):
    resp = ctx.login(ctx.client(), WEB_USER, "not-the-password")
    assert resp.status_code == 401, "expected 401, got %d" % resp.status_code


@test
def test_login_succeeds_and_shows_the_account(ctx):
    client = ctx.client()
    resp = ctx.login(client, WEB_USER, ORIGINAL_PW)
    assert resp.status_code == 302, "expected a redirect, got %d" % resp.status_code
    page = client.get("/account/")
    assert page.status_code == 200
    assert WEB_USER.encode() in page.data


@test
def test_account_page_never_leaks_a_bearer_token(ctx):
    client = ctx.client()
    ctx.login(client, WEB_USER, ORIGINAL_PW)
    page = client.get("/account/")
    with client.session_transaction() as sess:
        token = sess["member_token"]
    assert token.encode() not in page.data, "the session token was rendered into the page"


@test
def test_admin_area_denied_to_normal_user(ctx):
    client = ctx.client()
    ctx.login(client, WEB_USER, ORIGINAL_PW)
    resp = client.get("/admin/")
    assert resp.status_code == 403, "expected 403, got %d" % resp.status_code


@test
def test_admin_unlock_is_required_before_the_tools_open(ctx):
    client = ctx.client()
    ctx.login(client, ADMIN_USER, ADMIN_PW)
    resp = client.get("/admin/")
    assert resp.status_code == 302, "expected a redirect to unlock, got %d" % resp.status_code
    assert "/admin/unlock" in resp.headers["Location"]

    resp = ctx.unlock_admin(client, "the-wrong-password")
    assert resp.status_code == 401, "expected 401, got %d" % resp.status_code

    assert ctx.unlock_admin(client).status_code == 302
    assert client.get("/admin/").status_code == 200


@test
def test_password_change_is_accepted_by_the_game(ctx):
    client = ctx.client()
    ctx.login(client, WEB_USER, ORIGINAL_PW)
    token = ctx.csrf(client, "/account/password")
    resp = client.post("/account/password", data={
        "_csrf": token, "current_password": ORIGINAL_PW,
        "new_password": NEW_PW, "confirm_password": NEW_PW})
    assert resp.status_code == 302, "expected a redirect, got %d" % resp.status_code

    code = protocol_login(ctx.cfg, WEB_USER, NEW_PW)
    assert code == 0, "the game server refused the new password (ErrorType %d)" % code
    code = protocol_login(ctx.cfg, WEB_USER, ORIGINAL_PW)
    assert code != 0, "the game server still accepts the OLD password"


@test
def test_password_change_signs_the_session_out(ctx):
    """The server revokes every token on a change, so the cookie must go too."""
    client = ctx.client()
    ctx.login(client, WEB_USER, NEW_PW)
    token = ctx.csrf(client, "/account/password")
    client.post("/account/password", data={
        "_csrf": token, "current_password": NEW_PW,
        "new_password": ORIGINAL_PW, "confirm_password": ORIGINAL_PW})
    resp = client.get("/account/")
    assert resp.status_code == 302, "the session survived a password change"


@test
def test_password_change_requires_the_current_password(ctx):
    client = ctx.client()
    ctx.login(client, WEB_USER, ORIGINAL_PW)
    token = ctx.csrf(client, "/account/password")
    resp = client.post("/account/password", data={
        "_csrf": token, "current_password": "wrong-current",
        "new_password": NEW_PW, "confirm_password": NEW_PW})
    assert resp.status_code == 400, "expected 400, got %d" % resp.status_code
    assert protocol_login(ctx.cfg, WEB_USER, ORIGINAL_PW) == 0, \
        "the password changed anyway"


@test
def test_admin_actions(ctx):
    client = ctx.client()
    ctx.login(client, ADMIN_USER, ADMIN_PW)
    ctx.unlock_admin(client)
    victim = ctx.find(VICTIM)
    assert victim is not None

    token = ctx.csrf(client, "/admin/")
    common = {"_csrf": token, "user_id": victim["userId"], "npid": VICTIM}

    client.post("/admin/ban", data=dict(common, action="ban"))
    assert ctx.find(VICTIM)["banned"], "the ban did not take"
    assert protocol_login(ctx.cfg, VICTIM, VICTIM_PW) != 0, \
        "a banned account can still log in to the game"

    client.post("/admin/ban", data=dict(common, action="unban"))
    assert not ctx.find(VICTIM)["banned"], "the unban did not take"

    client.post("/admin/admin-flag", data=dict(common, action="promote"))
    assert ctx.find(VICTIM)["admin"], "the promotion did not take"
    client.post("/admin/admin-flag", data=dict(common, action="demote"))
    assert not ctx.find(VICTIM)["admin"], "the demotion did not take"

    resp = client.post("/admin/reset-password", data=dict(common),
                       follow_redirects=True)
    match = SECRET_RE.search(resp.data)
    assert match, "the generated password was not shown"
    generated = match.group(1).decode()
    assert protocol_login(ctx.cfg, VICTIM, generated) == 0, \
        "the game server rejected the generated password"

    # Shown exactly once: a reload must not repeat it.
    assert not SECRET_RE.search(client.get("/admin/").data), \
        "the generated password was shown a second time"


@test
def test_admin_action_appears_in_the_audit_log(ctx):
    client = ctx.client()
    ctx.login(client, ADMIN_USER, ADMIN_PW)
    ctx.unlock_admin(client)
    resp = client.get("/admin/audit")
    assert resp.status_code == 200, "audit page returned %d" % resp.status_code
    assert ADMIN_USER.encode() in resp.data, \
        "the acting admin is not attributed in the audit log"


@test
def test_delete_requires_exact_confirmation(ctx):
    client = ctx.client()
    ctx.login(client, ADMIN_USER, ADMIN_PW)
    ctx.unlock_admin(client)
    target = ctx.find(BYSTANDER)
    assert target is not None

    token = ctx.csrf(client, "/admin/")
    client.post("/admin/delete", data={
        "_csrf": token, "user_id": target["userId"], "npid": BYSTANDER,
        "confirm_username": "not-the-name"})
    assert ctx.find(BYSTANDER) is not None, "the account was deleted without confirmation"

    client.post("/admin/delete", data={
        "_csrf": token, "user_id": target["userId"], "npid": BYSTANDER,
        "confirm_username": BYSTANDER})
    assert ctx.find(BYSTANDER) is None, "the confirmed deletion did not happen"


@test
def test_banned_user_session_is_invalidated(ctx):
    """A ban must take effect on the next click, not at cookie expiry."""
    # test_admin_actions generated a new password for this account, so put a
    # known one back before signing in as them.
    victim = ctx.find(VICTIM)
    assert victim is not None
    ctx.admin.set_password(ctx.admin_token, victim["userId"], VICTIM_PW)

    client = ctx.client()
    ctx.login(client, VICTIM, VICTIM_PW)
    assert client.get("/account/").status_code == 200,         "the victim could not sign in before the ban"

    ctx.admin.set_banned(ctx.admin_token, victim["userId"], True, "test")
    try:
        resp = client.get("/account/")
        assert resp.status_code == 302, \
            "a banned member kept their session (HTTP %d)" % resp.status_code
    finally:
        ctx.admin.set_banned(ctx.admin_token, victim["userId"], False)


@test
def test_rate_limiter_eventually_blocks(ctx):
    # From a documentation-range address of its own (RFC 5737), not the one
    # every other test uses. The site forwards the visitor's address and the
    # server blocks that peer for fifteen minutes after eight failures -- on
    # a shared address this test would lock the rest of the suite out, and
    # the next run with it.
    from security import limiter
    limiter._hits.clear()
    client = ctx.client(ip="203.0.113.7")
    limit = ctx.cfg.login_limit_per_15min
    saw_429 = False
    for _ in range(limit + 2):
        resp = ctx.login(client, WEB_USER, "wrong-password-every-time")
        if resp.status_code == 429:
            saw_429 = True
            break
    limiter._hits.clear()
    assert saw_429, "the limiter never returned 429 after %d attempts" % (limit + 2)


@test
def test_unreachable_server_is_reported_not_crashed(ctx):
    """Point the client at a dead port and check the site says so."""
    from api import MemberApi
    original = ctx.app.member_api
    ctx.app.member_api = MemberApi("http://127.0.0.1:1", "")
    try:
        resp = ctx.client().get("/")
        assert resp.status_code == 200, "the landing page broke on an outage"
        assert b"not answering" in resp.data or b"unavailable" in resp.data.lower(), \
            "the outage was not reported to the visitor"
    finally:
        ctx.app.member_api = original


# Several tests share fixture state (the password changes partway through),
# so they run in a defined order rather than alphabetically.
ORDER = [
    "test_pages_render",
    "test_security_headers_present",
    "test_post_without_csrf_is_rejected",
    "test_register_rejects_invalid_npid",
    "test_register_rejects_password_mismatch",
    "test_register_creates_account",
    "test_registered_account_can_log_in_to_the_game",
    "test_duplicate_username_is_refused",
    "test_login_wrong_password_is_rejected",
    "test_login_succeeds_and_shows_the_account",
    "test_account_page_never_leaks_a_bearer_token",
    "test_admin_area_denied_to_normal_user",
    "test_admin_unlock_is_required_before_the_tools_open",
    "test_password_change_is_accepted_by_the_game",
    "test_password_change_signs_the_session_out",
    "test_password_change_requires_the_current_password",
    "test_admin_actions",
    "test_admin_action_appears_in_the_audit_log",
    "test_delete_requires_exact_confirmation",
    "test_banned_user_session_is_invalidated",
    "test_unreachable_server_is_reported_not_crashed",
    # Last: it deliberately fills the login rate limiter.
    "test_rate_limiter_eventually_blocks",
]


def env_hijacks(cfg):
    """Which settings the environment redirected away from the config file.

    An env var beats webui.cfg (see ENV_OVERRIDES in config.py), so pointing
    this suite at a throwaway config does not by itself mean a throwaway
    server is what it will talk to. The web image sets some of these itself,
    which is how a run aimed at a disposable server can arrive at the live
    one instead. Compare what the file asks for against what the config
    actually resolved to, and report every disagreement.
    """
    from config import ENV_OVERRIDES

    cp = configparser.ConfigParser()
    cp.read(cfg.path, encoding="utf-8")

    checked = (
        ("shadnet", "MemberApiUrl", cfg.member_api_url),
        ("shadnet", "AdminApiUrl", cfg.admin_api_url),
        ("shadnet", "Host", cfg.server_host),
        ("shadnet", "Port", str(cfg.server_port)),
    )
    hijacked = []
    for section, key, resolved in checked:
        try:
            wanted = cp.get(section, key).strip()
        except (configparser.NoSectionError, configparser.NoOptionError):
            continue
        if wanted and wanted != str(resolved):
            hijacked.append("  %s says %s=%s, but %s redirects it to %s"
                            % (cfg.path, key, wanted,
                               ENV_OVERRIDES[(section, key)], resolved))
    return hijacked


def main():
    if not os.environ.get("SHADNET_WEB_CONFIG"):
        print("Set SHADNET_TEST_CONFIG to a webui.cfg for a THROWAWAY server.",
              file=sys.stderr)
        return 2

    hijacked = env_hijacks(Config())
    if hijacked:
        print("Refusing to run: the environment overrides the test config.",
              file=sys.stderr)
        for line in hijacked:
            print(line, file=sys.stderr)
        print("Unset those variables, or point them at the throwaway server,",
              file=sys.stderr)
        print("so this suite cannot reach a live one.", file=sys.stderr)
        return 2

    try:
        ctx = Ctx()
    except ApiError as exc:
        print("Cannot reach the test server's APIs: %s" % exc, file=sys.stderr)
        print("Check MemberApiUrl/AdminApiUrl and the two keys, and that the\n"
              "account %r exists and is an admin." % ADMIN_USER, file=sys.stderr)
        return 2

    print("Config      %s" % ctx.cfg.path)
    print("Member API  %s" % ctx.cfg.member_api_url)
    print("Admin API   %s" % ctx.cfg.admin_api_url)
    print("Game server %s:%d" % (ctx.cfg.server_host, ctx.cfg.server_port))

    if not server_reachable(ctx.cfg):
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


if __name__ == "__main__":
    sys.exit(main())
