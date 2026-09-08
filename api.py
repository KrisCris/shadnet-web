"""HTTP clients for shadNet's member and admin REST APIs.

This replaces the previous design, which reimplemented Database::HashPassword
and wrote to the server's SQLite file directly.  That existed only because the
fork this site was first written against predated these APIs.  Talking to the
server over HTTP means:

  * no password hash to reproduce, so no way to write one the game rejects
  * no shared volume, no uid matching, no SQLite locking concerns
  * administrative actions land in the server's audit log, attributed to the
    admin who performed them
  * `kick` becomes possible at all, which a database write cannot do

Both APIs use the same shape: an optional pre-shared key in a header that
gates the endpoint entirely, plus a per-session bearer token issued by
/login.  Errors come back as {"error": {"code": int, "message": str}}.
"""

import copy
import json
import socket
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 10.0

# error.code is carried on ApiError for logging, but nothing here branches on
# it. The two APIs number the same conditions differently -- a rejected API key
# is 498 on the member API and 4013 on the admin one -- so a table of names
# here would be two tables, both duplicating the server's and both able to
# drift from it silently. HTTP status says everything the site needs: 401 and
# 403 mean sign in again, anything else is shown to the user in the server's
# own words.


class ApiError(Exception):
    """A structured error from the server, or a transport failure."""

    def __init__(self, message, status=None, code=None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code

    @property
    def is_unreachable(self):
        return self.status is None

    def __str__(self):
        return self.message


class _Client:
    def __init__(self, base_url, api_key="", key_header="", timeout=DEFAULT_TIMEOUT):
        self.base_url = (base_url or "").rstrip("/")
        self.api_key = api_key or ""
        self.key_header = key_header
        self.timeout = timeout
        self.forwarded_for = ""

    def for_client(self, ip):
        """A copy of this client that speaks on behalf of one visitor.

        Both APIs throttle failed logins per peer. Every member reaches them
        through this one process, so without a forwarded address they would
        all share a single bucket and one person guessing their own password
        would lock out the whole server. The server ignores the header unless
        ApiTrustedProxies names us, so this cannot be used to dodge a block.

        A copy rather than an attribute set in place: the WSGI server handles
        requests on several threads at once.
        """
        clone = copy.copy(self)
        clone.forwarded_for = ip or ""
        return clone

    def _request(self, method, path, token=None, body=None, params=None):
        url = self.base_url + path
        if params:
            # Drop empty values so we never send search=&filter=
            clean = {k: v for k, v in params.items() if v not in (None, "")}
            if clean:
                url += "?" + urllib.parse.urlencode(clean)

        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.api_key and self.key_header:
            headers[self.key_header] = self.api_key
        if self.forwarded_for:
            headers["X-Forwarded-For"] = self.forwarded_for
        if token:
            headers["Authorization"] = "Bearer " + token

        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw)
                err = payload.get("error") or {}
                raise ApiError(
                    err.get("message") or "The server rejected the request.",
                    status=exc.code,
                    code=err.get("code"),
                ) from None
            except (ValueError, AttributeError):
                raise ApiError(
                    "The server returned an unexpected response (HTTP %d)." % exc.code,
                    status=exc.code,
                ) from None
        except (urllib.error.URLError, socket.timeout, ConnectionError) as exc:
            # No status: the server could not be reached at all.  Callers show
            # this differently from a rejection, because it is an operator
            # problem rather than a user one.
            raise ApiError(
                "The shadNet server is not reachable (%s)." % (getattr(exc, "reason", exc),)
            ) from None
        except ValueError:
            raise ApiError("The server sent a response this site could not read.") from None


class MemberApi(_Client):
    """Self-service: registration, sign-in, and a member's own account."""

    def __init__(self, base_url, api_key="", timeout=DEFAULT_TIMEOUT):
        super().__init__(base_url, api_key, "X-Member-Api-Key", timeout)

    def status(self):
        return self._request("GET", "/member/v1/status")

    def register(self, npid, email, password, key=""):
        body = {"npid": npid, "email": email, "password": password}
        if key:
            body["key"] = key
        return self._request("POST", "/member/v1/register", body=body)

    def login(self, npid, password):
        return self._request(
            "POST", "/member/v1/login", body={"npid": npid, "password": password}
        )

    def logout(self, token):
        return self._request("POST", "/member/v1/logout", token=token)

    def me(self, token):
        return self._request("GET", "/member/v1/me", token=token)

    def set_password(self, token, current_password, new_password):
        return self._request(
            "POST",
            "/member/v1/me/password",
            token=token,
            # Field names are the server's: "current" and "password".
            body={"current": current_password, "password": new_password},
        )


class AdminApi(_Client):
    """Operator tooling.  Every call is attributed to the signed-in admin."""

    def __init__(self, base_url, api_key="", timeout=DEFAULT_TIMEOUT):
        super().__init__(base_url, api_key, "X-Admin-Api-Key", timeout)

    def status(self):
        return self._request("GET", "/admin/v1/status")

    def login(self, npid, password):
        return self._request(
            "POST", "/admin/v1/login", body={"npid": npid, "password": password}
        )

    def logout(self, token):
        return self._request("POST", "/admin/v1/logout", token=token)

    def overview(self, token):
        return self._request("GET", "/admin/v1/overview", token=token)

    def online(self, token):
        return self._request("GET", "/admin/v1/online", token=token)

    def users(self, token, search="", filter_="", limit=100, offset=0):
        return self._request(
            "GET",
            "/admin/v1/users",
            token=token,
            params={"search": search, "filter": filter_, "limit": limit, "offset": offset},
        )

    def user(self, token, user_id):
        return self._request("GET", "/admin/v1/users/%d" % user_id, token=token)

    def set_banned(self, token, user_id, banned, reason=""):
        body = {"banned": bool(banned)}
        if reason:
            body["reason"] = reason
        return self._request(
            "POST", "/admin/v1/users/%d/ban" % user_id, token=token, body=body
        )

    def set_admin(self, token, user_id, admin, reason=""):
        body = {"admin": bool(admin)}
        if reason:
            body["reason"] = reason
        return self._request(
            "POST", "/admin/v1/users/%d/admin" % user_id, token=token, body=body
        )

    def set_password(self, token, user_id, password=None):
        """Omit the password and the server generates one and returns it."""
        body = {} if password is None else {"password": password}
        return self._request(
            "POST", "/admin/v1/users/%d/password" % user_id, token=token, body=body
        )

    def kick(self, token, user_id):
        return self._request("POST", "/admin/v1/users/%d/kick" % user_id, token=token)

    def delete_user(self, token, user_id):
        return self._request("DELETE", "/admin/v1/users/%d" % user_id, token=token)

    def audit(self, token, limit=50, offset=0):
        return self._request(
            "GET", "/admin/v1/audit", token=token, params={"limit": limit, "offset": offset}
        )
