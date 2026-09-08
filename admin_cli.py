"""Command-line administration for the shadNet web frontend.

Its main job is bootstrapping: a fresh shadNet database has no account with
admin=1, and the server never sets that flag itself (Database::SetAdmin is
defined but never called), so the first administrator has to be promoted from
outside the website.

Usage:
  python admin_cli.py list
  python admin_cli.py promote <ONLINE_ID>
  python admin_cli.py demote  <ONLINE_ID>
  python admin_cli.py passwd  <ONLINE_ID> [NEW_PASSWORD]
  python admin_cli.py ban     <ONLINE_ID>
  python admin_cli.py unban   <ONLINE_ID>
  python admin_cli.py delete  <ONLINE_ID>
  python admin_cli.py verify-hash <ONLINE_ID> <PASSWORD>
"""

import argparse
import datetime
import getpass
import secrets
import string
import sys

import passwords
from config import Config, ConfigError
from store import Store, StoreError


def _fmt(value):
    if not value:
        return "never"
    try:
        return datetime.datetime.fromtimestamp(int(value)).strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError, OverflowError):
        return "?"


def _find(store, username):
    row = store.get_user_by_username(username)
    if row is None:
        print("No account named %r." % username, file=sys.stderr)
        return None
    return row


def cmd_list(store, args):
    rows = store.list_users()
    if not rows:
        print("No accounts registered yet.")
        return 0
    print("%-5s %-18s %-30s %-17s %-17s %s"
          % ("ID", "ONLINE ID", "EMAIL", "CREATED", "LAST LOGIN", "FLAGS"))
    for r in rows:
        flags = []
        if r["admin"]:
            flags.append("admin")
        if r["banned"]:
            flags.append("banned")
        print("%-5s %-18s %-30s %-17s %-17s %s"
              % (r["user_id"], r["username"], r["email"],
                 _fmt(r["creation"]), _fmt(r["last_login"]), ",".join(flags) or "-"))
    counts = store.counts()
    print("\n%(total)d account(s), %(admins)d administrator(s), %(banned)d banned." % counts)
    return 0


def cmd_promote(store, args):
    row = _find(store, args.username)
    if row is None:
        return 1
    store.set_admin(row["user_id"], True)
    print("%s is now an administrator." % row["username"])
    print("Note: this also lets them delete other players' accounts in-game.")
    return 0


def cmd_demote(store, args):
    row = _find(store, args.username)
    if row is None:
        return 1
    if store.counts()["admins"] <= 1 and row["admin"]:
        print("Refusing to remove the last administrator.", file=sys.stderr)
        return 1
    store.set_admin(row["user_id"], False)
    print("%s is no longer an administrator." % row["username"])
    return 0


def cmd_passwd(store, args):
    row = _find(store, args.username)
    if row is None:
        return 1
    new = args.password
    generated = False
    if not new:
        new = getpass.getpass("New password (blank to generate one): ")
        if not new:
            alphabet = string.ascii_letters + string.digits
            new = "".join(secrets.choice(alphabet) for _ in range(16))
            generated = True
        else:
            again = getpass.getpass("Confirm: ")
            if again != new:
                print("Passwords do not match.", file=sys.stderr)
                return 1
    salt = passwords.generate_salt()
    store.set_password(row["user_id"], passwords.hash_password(new, salt), salt)
    print("Password updated for %s." % row["username"])
    if generated:
        print("New password: %s" % new)
    print("They must also update it in the emulator's shadNet settings.")
    return 0


def cmd_ban(store, args):
    row = _find(store, args.username)
    if row is None:
        return 1
    store.set_banned(row["user_id"], args.value)
    print("%s has been %s." % (row["username"], "banned" if args.value else "unbanned"))
    return 0


def cmd_delete(store, args):
    row = _find(store, args.username)
    if row is None:
        return 1
    typed = input("Type %s to permanently delete this account: " % row["username"]).strip()
    if typed.lower() != row["username"].lower():
        print("Cancelled.")
        return 1
    store.delete_user(row["user_id"])
    print("%s deleted, along with their scores and friendships." % row["username"])
    return 0


def cmd_verify_hash(store, args):
    """Prove this tool's hashing matches what the server stored."""
    row = _find(store, args.username)
    if row is None:
        return 1
    ok = passwords.verify_password(args.password, bytes(row["salt"]), bytes(row["hash"]))
    print("Password %s for %s." % ("MATCHES" if ok else "does NOT match", row["username"]))
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser(description="shadNet account administration")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="show every account").set_defaults(func=cmd_list)

    sp = sub.add_parser("promote", help="grant administrator rights")
    sp.add_argument("username"); sp.set_defaults(func=cmd_promote)

    sp = sub.add_parser("demote", help="revoke administrator rights")
    sp.add_argument("username"); sp.set_defaults(func=cmd_demote)

    sp = sub.add_parser("passwd", help="set a new password")
    sp.add_argument("username"); sp.add_argument("password", nargs="?", default="")
    sp.set_defaults(func=cmd_passwd)

    sp = sub.add_parser("ban", help="ban an account")
    sp.add_argument("username"); sp.set_defaults(func=cmd_ban, value=True)

    sp = sub.add_parser("unban", help="lift a ban")
    sp.add_argument("username"); sp.set_defaults(func=cmd_ban, value=False)

    sp = sub.add_parser("delete", help="permanently delete an account")
    sp.add_argument("username"); sp.set_defaults(func=cmd_delete)

    sp = sub.add_parser("verify-hash", help="check a password against the stored hash")
    sp.add_argument("username"); sp.add_argument("password")
    sp.set_defaults(func=cmd_verify_hash)

    args = p.parse_args()
    try:
        cfg = Config()
    except ConfigError as exc:
        print("Configuration problem:\n  %s" % exc, file=sys.stderr)
        return 2
    store = Store(cfg.db_path)
    try:
        return args.func(store, args)
    except StoreError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
