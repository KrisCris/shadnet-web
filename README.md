# shadNet web frontend

Account registration and user management for a private shadNet server —
the equivalent of the register pages on hunters.alsunaydi.net or
thehuntersdream.com, for your own server.

Scope is deliberately narrow: **accounts only**. No friends UI, no
scoreboards, no session browser.

---

## Quick start

1. Run `setup.bat` once. It creates `.venv`, installs Flask and Waitress, and
   copies `webui.cfg.example` to `webui.cfg`.
2. Edit `webui.cfg`. The one setting you *must* get right is
   `DatabasePath` — the full path to your server's `db\shadnet.db`.
3. Start `shadnet.exe` (needed for registration).
4. Run `run.bat`, then open <http://127.0.0.1:8080>.
5. Register your account, then make it an administrator:

   ```
   admin.bat promote YourOnlineID
   ```

   A fresh shadNet database has no administrator, and the server never
   creates one — so this first promotion has to happen from the command line.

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

Registration is gated by your server's `RegistrationSecretKey` (set in
`shadnet.cfg`, not here). Two ways to run it:

- **`[shadnet] RegistrationSecretKey` empty** (default) — the registration
  form shows an "Invite key" box and the visitor must know the key. Use this
  if the site is reachable beyond your own machine.
- **Key filled in** — the site supplies it and the box is hidden, so anyone
  who can load the page can register. Only sensible when `Host` is loopback
  or a trusted tailnet.

Either way the server does the checking; the site just passes the key along.

---

## How it works, and why

The shadNet server offers two interfaces, and neither one is sufficient
alone:

- The **TCP protocol** on port 31313 can create accounts and verify logins,
  but has no command for changing a password, banning, promoting or listing
  users. `SendResetToken` and `ResetPassword` exist in the `CommandType` enum
  but are never dispatched, and `Database::BanUser` / `Database::SetAdmin`
  are defined in C++ but never called from anywhere.
- The **WebApi** on port 31315 is for the game, not for people. It
  authenticates with `Authorization: Bearer <account.token>` and serves PSN
  emulation routes (`/v1/users/...`). It has no account management at all.

So the site is split in two:

| Action | Route | Reason |
|---|---|---|
| Register | protocol `Create` | keeps the server enforcing the invite key, the Online ID rules, the banned-domain list and uniqueness |
| Website sign-in | local hash check | `CmdLogin` calls `UpdateLoginTime` and refuses with `LoginAlreadyLoggedIn` while the player is in-game — using it would lock people out of the site while they play |
| Change password | direct SQLite | no server command exists |
| Ban / promote / delete / list | direct SQLite | no server command exists |

**This means the site must run on the same machine as `shadnet.exe`**, since
it opens the server's database file directly.

### Password compatibility

Because password changes are written straight to the database, they have to
reproduce `Database::HashPassword` exactly or the game would stop accepting
the password. That function is *not* PBKDF2:

```
h = utf8(password) + salt          # 64-byte salt, so the salt is only
repeat 100000: h = SHA256(h)       # mixed in at the very first round
```

`passwords.py` reimplements it, and `test_e2e.py` proves it end to end:
it changes a password through the website and then performs a genuine
protocol login against a real `shadnet.exe`.

---

## Administration

Everything in the admin page is also available from the command line, which
is what you need for bootstrapping and for recovering if you lock yourself
out.

```
admin.bat list                     show every account
admin.bat promote  <OnlineID>      grant administrator rights
admin.bat demote   <OnlineID>      revoke them
admin.bat passwd   <OnlineID>      set a password (prompts, or generates one)
admin.bat ban      <OnlineID>
admin.bat unban    <OnlineID>
admin.bat delete   <OnlineID>      permanent; asks you to type the name
admin.bat verify-hash <OnlineID> <password>
```

Guard rails in the web UI: you cannot ban yourself, cannot remove your own
administrator rights, cannot remove the last administrator, and deleting an
account requires typing its Online ID exactly.

**Promoting someone is not purely cosmetic.** `account.admin` is read by the
server at login, and `cmd_account.cpp` lets an account with `admin = 1`
delete *other players'* accounts from inside the game. That behaviour is
built into the server, not added by this site.

### Password resets

There is no email reset, because the server never sends mail — the `email`
column exists only to keep accounts unique. An administrator generates a new
password from the admin page or with `admin.bat passwd`, and it is displayed
exactly once. Hand it over through a channel you trust and have the player
change it afterwards.

---

## Security notes

- `account.token` is the WebApi bearer credential. It is never rendered in
  any page or written to any log, and a test asserts this.
- CSRF tokens on every POST; sessions are `HttpOnly` + `SameSite=Lax`.
- Sign-in and registration are rate limited per IP. `X-Forwarded-For` is
  honoured **only** when `BehindReverseProxy=true`, because trusting it
  otherwise would let anyone spoof past the limiter.
- The signed-in account is re-read from the database on every request, so a
  ban, deletion or demotion takes effect immediately rather than at session
  expiry.
- Sign-in failures give the same message whether or not the account exists,
  so the form cannot be used to enumerate Online IDs.
- Sessions are signed with a key generated on first run and kept in
  `instance/session.key`. Delete that file to sign everybody out.
- The site speaks plain HTTP. That is fine over loopback or a tailnet; if you
  expose it more widely, put it behind an HTTPS reverse proxy and set both
  `BehindReverseProxy=true` and `SESSION_COOKIE_SECURE` in `app.py`.

---

## Running the tests

The suite needs a **throwaway** shadNet server — it creates and deletes
accounts, so never point it at your live database.

```
set SHADNET_TEST_CONFIG=C:\path\to\throwaway\webui.test.cfg
.venv\Scripts\python.exe test_e2e.py
```

That config should point `DatabasePath` at the throwaway server's database
and `[shadnet] Port` at the port it is listening on.

To build a throwaway server: copy your shadNet release folder somewhere
temporary (you can skip `vc_redist.exe` and the `db` folder), give the copy a
`shadnet.cfg` with `Host=127.0.0.1`, distinct ports such as `41313`/`41314`/
`41315`, and its own `RegistrationSecretKey`, then start `shadnet.exe` there.
It creates a fresh empty database of its own.

---

## Files

| File | Purpose |
|---|---|
| `webui.cfg` | all deployment settings; nothing is hardcoded |
| `app.py` | application factory, security headers, error pages |
| `config.py` | config loading and the session key |
| `protocol.py` | shadNet TCP client — registration only |
| `store.py` | direct SQLite access |
| `passwords.py` | `Database::HashPassword` reimplemented |
| `security.py` | CSRF, rate limiting, auth decorators |
| `views_public.py` | landing, register, sign in/out |
| `views_account.py` | account overview, change password |
| `views_admin.py` | user list and administrative actions |
| `admin_cli.py` | command-line administration and bootstrapping |
| `test_e2e.py` | end-to-end tests against a real server |
