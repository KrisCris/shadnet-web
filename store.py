"""Direct SQLite access to the shadNet database.

Used for everything the protocol cannot do -- which is most management.
The server exposes no command for changing a password, banning, promoting,
or listing users: Database::BanUser and Database::SetAdmin exist in the C++
but are never called from any dispatch path, and SendResetToken /
ResetPassword appear in the CommandType enum without an implementation.

shadnet.exe holds this same database open in WAL mode while it runs, so
every connection sets a busy timeout and writes stay in short transactions.
Password and ban changes are picked up on the player's next login because
CmdLogin re-reads the account row each time; nothing is cached in the server.
"""

import os
import sqlite3
import time

BUSY_TIMEOUT_MS = 5000


class StoreError(Exception):
    pass


class Store:
    def __init__(self, db_path: str):
        self.db_path = db_path

    def connect(self) -> sqlite3.Connection:
        if not os.path.exists(self.db_path):
            raise StoreError(
                "shadNet database not found at %s -- check shadnet.DatabasePath "
                "in webui.cfg. The server creates it on first run." % self.db_path
            )
        con = sqlite3.connect(self.db_path, timeout=BUSY_TIMEOUT_MS / 1000.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout = %d" % BUSY_TIMEOUT_MS)
        con.execute("PRAGMA foreign_keys = ON")
        return con

    # ---- reads -------------------------------------------------------

    def get_user_by_username(self, username: str):
        """Case-insensitive: the schema declares UNIQUE(username COLLATE NOCASE)."""
        with self.connect() as con:
            return con.execute(
                "SELECT * FROM account WHERE username = ? COLLATE NOCASE", (username,)
            ).fetchone()

    def get_user_by_id(self, user_id: int):
        with self.connect() as con:
            return con.execute(
                "SELECT * FROM account WHERE user_id = ?", (user_id,)
            ).fetchone()

    def list_users(self, search: str = ""):
        sql = (
            "SELECT a.user_id, a.username, a.email, a.admin, a.banned, a.stat_agent,"
            "       t.creation, t.last_login "
            "FROM account a LEFT JOIN account_timestamp t ON t.user_id = a.user_id "
        )
        params = ()
        if search:
            sql += "WHERE a.username LIKE ? COLLATE NOCASE OR a.email LIKE ? COLLATE NOCASE "
            like = "%%%s%%" % search
            params = (like, like)
        sql += "ORDER BY a.user_id"
        with self.connect() as con:
            return con.execute(sql, params).fetchall()

    def counts(self):
        with self.connect() as con:
            row = con.execute(
                "SELECT COUNT(*) AS total,"
                "       COALESCE(SUM(banned), 0) AS banned,"
                "       COALESCE(SUM(admin), 0)  AS admins FROM account"
            ).fetchone()
            return dict(row)

    # ---- writes ------------------------------------------------------

    def set_password(self, user_id: int, new_hash: bytes, new_salt: bytes) -> None:
        with self.connect() as con:
            cur = con.execute(
                "UPDATE account SET hash = ?, salt = ? WHERE user_id = ?",
                (new_hash, new_salt, user_id),
            )
            if cur.rowcount != 1:
                raise StoreError("no account with id %d" % user_id)

    def set_banned(self, user_id: int, banned: bool) -> None:
        with self.connect() as con:
            cur = con.execute(
                "UPDATE account SET banned = ? WHERE user_id = ?",
                (1 if banned else 0, user_id),
            )
            if cur.rowcount != 1:
                raise StoreError("no account with id %d" % user_id)

    def set_admin(self, user_id: int, admin: bool) -> None:
        """Mirrors Database::SetAdmin, which the server never calls itself.

        Note this flag is not cosmetic: cmd_account.cpp lets an account with
        admin=1 delete *other* players' accounts over the game protocol.
        """
        with self.connect() as con:
            cur = con.execute(
                "UPDATE account SET admin = ? WHERE user_id = ?",
                (1 if admin else 0, user_id),
            )
            if cur.rowcount != 1:
                raise StoreError("no account with id %d" % user_id)

    def delete_user(self, user_id: int) -> None:
        """Remove an account and everything keyed to it.

        friendship cascades via its foreign key, but account_timestamp and
        score reference user_id without one, so they are cleared explicitly.
        """
        with self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM score WHERE user_id = ?", (user_id,))
            con.execute("DELETE FROM account_timestamp WHERE user_id = ?", (user_id,))
            cur = con.execute("DELETE FROM account WHERE user_id = ?", (user_id,))
            if cur.rowcount != 1:
                con.execute("ROLLBACK")
                raise StoreError("no account with id %d" % user_id)

    def touch_creation_timestamp(self, user_id: int) -> None:
        """Ensure a newly created account has an account_timestamp row.

        The server writes one on creation; this is a no-op safety net so the
        admin list never shows a blank 'created' column.
        """
        with self.connect() as con:
            con.execute(
                "INSERT OR IGNORE INTO account_timestamp (user_id, creation) VALUES (?, ?)",
                (user_id, int(time.time())),
            )
