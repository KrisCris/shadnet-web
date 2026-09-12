# shadNet web frontend

Account registration and user management for a private shadNet server —
the equivalent of the register pages on hunters.alsunaydi.net or
thehuntersdream.com, for your own server.

Scope is deliberately narrow: **accounts only**. No friends UI, no
scoreboards, no session browser.

It is a client of shadNet's REST APIs and keeps no data of its own, so it
does not need to run on the same machine as the server — only somewhere that
can reach those two ports.

---

## Quick start

1. In `shadnet.cfg`, turn the member API on and give both APIs a key:

   ```ini
   MemberApiEnabled=true
   MemberApiHost=127.0.0.1
   MemberApiPort=31360
   MemberApiKey=<openssl rand -hex 32>
   AdminApiEnabled=true
   AdminApiHost=127.0.0.1
   AdminApiPort=31350
   AdminApiKey=<openssl rand -hex 32>
   ApiTrustedProxies=local
   ```

   Leaving a key blank does not disable it: the server generates one on first
   start and writes it back to `shadnet.cfg`, and then only the server knows
   it. Copy it out, or set it yourself.

2. Run `setup.bat` once. It creates `.venv`, installs Flask and Waitress, and
   copies `webui.cfg.example` to `webui.cfg`.
3. Edit `webui.cfg`: the API URLs and the two keys must match step 1.
4. Start `shadnet.exe`.
5. Run `run.bat`, then open <http://127.0.0.1:8080>.
6. Register your account, then make it an administrator by adding it to
   `AdminsList` in `shadnet.cfg` and restarting the server. It promotes every
   listed account at startup — but the account has to exist first, which is
   why you register before promoting.

---

## Who can reach the site

`[web] Host` in `webui.cfg` decides this, and nothing else does. It ships as
`127.0.0.1`, meaning the site is private to the machine it runs on until you
deliberately change it.

| `Host` | Who can load the page |
|---|---|
| `127.0.0.1` | only this machine (default) |
| `100.x.y.z` | anyone on your Tailscale network |
| `192.168.x.y` | anyone on your LAN |
| `0.0.0.0` | every interface — anyone who can route to this host |

The startup banner always prints what the current setting means, so you can
see at a glance whether you have widened it.

### The invite key

Whether a key is needed at all is your server's decision:
`RegistrationSecretKey` in `shadnet.cfg`. The site asks
`/member/v1/status` at page load and shows the field only if the server says
one is required. What you choose here is who types it:

- **`[shadnet] RegistrationSecretKey` empty** (default) — the form shows an
  "Invite key" box and the visitor must know the key. Use this if the site is
  reachable beyond your own machine.
- **Key filled in** — the site supplies it and the box is hidden, so anyone
  who can load the page can register. Only sensible when `Host` is loopback
  or a trusted tailnet.

`[policy] RegistrationEnabled` is separate: it closes sign-ups on the website
without touching the server, which has no such switch of its own.

---

## How it works

Everything goes through two REST APIs on the server:

| Action | Endpoint |
|---|---|
| Registration | `POST /member/v1/register` |
| Website sign-in | `POST /member/v1/login` → bearer token |
| Who am I | `GET /member/v1/me` |
| Change own password | `POST /member/v1/me/password` |
| Admin sign-in | `POST /admin/v1/login` → separate bearer token |
| User list, counts | `GET /admin/v1/users`, `/admin/v1/overview` |
| Ban, promote, kick, reset, delete | `POST /admin/v1/users/<id>/...` |
| Audit log | `GET /admin/v1/audit` |

The Flask session stores those bearer tokens, never a user id, and
`/member/v1/me` is called once per request. That keeps the server the single
authority: a ban, a demotion, a deletion or a password change takes effect on
the member's next click rather than at cookie expiry.

Earlier versions of this site wrote to the server's SQLite database directly,
because the fork it was first written against had no such APIs. Nothing does
that any more — there is no shared volume, no uid to match, and no
reimplementation of the server's password hash to keep in step.

### Two sign-ins for administrators

Admin actions need their own token from `/admin/v1/login`, so the site asks an
administrator to confirm their password once per session at `/admin/unlock`.
That is not ceremony: the admin API records every action against the token
that performed it, so a shared API key would make the audit log say only "the
website did it".

The site offers that unlock only to accounts `/member/v1/me` reports as
admins. A blind attempt would be counted as a failure against the admin API's
per-peer limit — five failures block admin sign-in for five minutes, and
every member reaches the API through this one site.

### Failed logins are counted per player

Both APIs throttle failed sign-ins by peer address. Without help they would
see only the website's address, so eight wrong passwords from anyone would
lock out everyone for fifteen minutes. The site sends the visitor's address
in `X-Forwarded-For`, and the server honours it only from hops listed in
`ApiTrustedProxies` — set that to `local` (loopback plus private ranges), or
to the site's exact address.

---

## Administration

The admin pages cover the user list with search and paging, ban/unban,
promote/demote, kick, password reset, deletion, and the audit log.

Guard rails: the ban button is disabled on your own row, deleting an account
requires typing its Online ID exactly, and the server refuses to let an admin
ban or demote themselves regardless of what the site sends.

**Promoting someone is not purely cosmetic.** `account.admin` is read by the
server at login, and `cmd_account.cpp` lets an account with `admin = 1`
delete *other players'* accounts from inside the game. That behaviour is
built into the server, not added by this site.

### Password resets

There is no email reset, because the server never sends mail — the `email`
column exists only to keep accounts unique. An administrator generates a new
password from the admin page; the server generates the value, invalidates the
old one, disconnects the player if they are online, and the site shows it
exactly once. Hand it over through a channel you trust and have the player
change it afterwards.

There is no command-line tool any more. `curl` against the admin API does the
same job, and creating the first administrator is `AdminsList` in
`shadnet.cfg`.

---

## Security notes

- The site never sees a password hash and never writes to the database.
  Passwords are forwarded to the server, which owns the hashing.
- CSRF tokens on every POST; sessions are `HttpOnly` + `SameSite=Lax`.
- Sign-in and registration are rate limited per IP here as well, so obvious
  abuse never reaches the server. `X-Forwarded-For` is honoured **only** when
  `BehindReverseProxy=true`, because trusting it otherwise would let anyone
  spoof past the limiter.
- Sign-in failures are reported in the server's own words, which are the same
  whether or not the account exists, so the form cannot enumerate Online IDs.
- Bearer tokens live in the session cookie and are never rendered into a page;
  a test asserts this.
- Sessions are signed with a key generated on first run and kept in
  `instance/session.key`. Delete that file to sign everybody out.
- The site speaks plain HTTP, and so do the APIs. That is fine over loopback
  or a tailnet; if you expose the site more widely, put it behind an HTTPS
  reverse proxy and set both `BehindReverseProxy=true` and
  `SESSION_COOKIE_SECURE` in `app.py`.

---

## Running the tests

The suite needs a **throwaway** shadNet server — it creates and deletes
accounts, so never point it at your live database.

```
set SHADNET_TEST_CONFIG=C:\path\to\throwaway\webui.test.cfg
set SHADNET_TEST_ADMIN=webadmin
set SHADNET_TEST_ADMIN_PW=admin-password-0
.venv\Scripts\python.exe test_e2e.py
```

That config points at the throwaway server's member and admin APIs, and
`[shadnet] Port` at its game port — the suite performs a real protocol login
to prove the game accepts what the website wrote.

To build a throwaway server: copy your shadNet release folder somewhere
temporary (you can skip `vc_redist.exe` and the `db` folder), give the copy a
`shadnet.cfg` with `Host=127.0.0.1`, distinct ports such as `41313`/`41314`/
`41315`/`41360`/`41350`, its own API keys, its own `RegistrationSecretKey`,
and `AdminsList=webadmin`. Start it once, register `webadmin` through the
site, then restart it so the promotion applies.

---

## Files

| File | Purpose |
|---|---|
| `webui.cfg` | all deployment settings; nothing is hardcoded |
| `app.py` | application factory, security headers, error pages |
| `api.py` | REST clients for the member and admin APIs |
| `config.py` | config loading and the session key |
| `security.py` | CSRF, rate limiting, sessions, auth decorators |
| `views_public.py` | landing, register, sign in/out |
| `views_account.py` | account overview, change password |
| `views_admin.py` | unlock, user list, admin actions, audit log |
| `test_e2e.py` | end-to-end tests against a real server |

## Published container image

The Container image workflow builds this checkout, verifies an isolated login
page, then publishes private GHCR images with `main`, `sha-<full-commit>` and
release tags. PR builds run the checks without publishing.

The Compose deployment now lives in
[KrisCris/shadNet](https://github.com/KrisCris/shadNet/blob/bloodborne-coop/documentation/docker.md).
Enable its `web` profile and set `SHADNET_WEB_IMAGE` to
`ghcr.io/kriscris/shadnet-web:main` or a pinned SHA/digest. Pulling this private
image requires `docker login ghcr.io` with `read:packages` access. The image
contains no live webui.cfg, session key, server API key or user data.
