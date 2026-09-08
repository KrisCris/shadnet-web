"""Administrator pages: user list, ban, promote, delete, password reset."""

import secrets
import string

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)

import passwords
from security import admin_required, check_csrf, current_user
from store import StoreError

bp = Blueprint("admin", __name__, url_prefix="/admin")

RESET_ALPHABET = string.ascii_letters + string.digits


def _generate_password(length: int = 16) -> str:
    return "".join(secrets.choice(RESET_ALPHABET) for _ in range(length))


def _target(user_id_raw: str):
    try:
        user_id = int(user_id_raw)
    except (TypeError, ValueError):
        return None
    return current_app.store.get_user_by_id(user_id)


@bp.route("/")
@admin_required
def users():
    search = request.args.get("q", "").strip()
    rows = current_app.store.list_users(search)
    return render_template(
        "admin.html",
        users=rows,
        search=search,
        me=current_user(),
        cfg=current_app.shadnet_config,
        stats=current_app.store.counts(),
        # Popped from the session so a generated password is shown exactly
        # once and never appears in a URL, access log or browser history.
        reset_result=session.pop("reset_for", ""),
        reset_password=session.pop("reset_pw", ""),
    )


@bp.route("/ban", methods=["POST"])
@admin_required
def ban():
    check_csrf()
    me = current_user()
    target = _target(request.form.get("user_id"))
    if target is None:
        flash("No such account.", "error")
        return redirect(url_for("admin.users"))
    if target["user_id"] == me["user_id"]:
        flash("You cannot ban your own account.", "error")
        return redirect(url_for("admin.users"))

    banned = request.form.get("action") == "ban"
    current_app.store.set_banned(target["user_id"], banned)
    current_app.logger.info("%s %s account %s", me["username"],
                            "banned" if banned else "unbanned", target["username"])
    flash("%s has been %s." % (target["username"], "banned" if banned else "unbanned"),
          "success")
    return redirect(url_for("admin.users"))


@bp.route("/admin-flag", methods=["POST"])
@admin_required
def admin_flag():
    check_csrf()
    me = current_user()
    target = _target(request.form.get("user_id"))
    if target is None:
        flash("No such account.", "error")
        return redirect(url_for("admin.users"))

    make_admin = request.form.get("action") == "promote"
    if not make_admin:
        if target["user_id"] == me["user_id"]:
            flash("You cannot remove your own administrator rights.", "error")
            return redirect(url_for("admin.users"))
        if current_app.store.counts()["admins"] <= 1:
            flash("Refusing to remove the last administrator.", "error")
            return redirect(url_for("admin.users"))

    current_app.store.set_admin(target["user_id"], make_admin)
    current_app.logger.info("%s %s %s", me["username"],
                            "promoted" if make_admin else "demoted", target["username"])
    flash("%s is %s an administrator. Note this also lets them delete other "
          "accounts from inside the game." % (
              target["username"], "now" if make_admin else "no longer"), "success")
    return redirect(url_for("admin.users"))


@bp.route("/reset-password", methods=["POST"])
@admin_required
def reset_password():
    check_csrf()
    me = current_user()
    target = _target(request.form.get("user_id"))
    if target is None:
        flash("No such account.", "error")
        return redirect(url_for("admin.users"))

    new_password = _generate_password()
    salt = passwords.generate_salt()
    current_app.store.set_password(
        target["user_id"], passwords.hash_password(new_password, salt), salt
    )
    current_app.logger.info("%s reset the password for %s", me["username"], target["username"])
    # Handed over via the session, not the URL: query strings end up in
    # server logs, browser history and Referer headers.
    session["reset_for"] = target["username"]
    session["reset_pw"] = new_password
    return redirect(url_for("admin.users"))


@bp.route("/delete", methods=["POST"])
@admin_required
def delete():
    check_csrf()
    me = current_user()
    target = _target(request.form.get("user_id"))
    if target is None:
        flash("No such account.", "error")
        return redirect(url_for("admin.users"))
    if target["user_id"] == me["user_id"]:
        flash("You cannot delete your own account here.", "error")
        return redirect(url_for("admin.users"))

    typed = request.form.get("confirm_username", "").strip()
    if typed.lower() != target["username"].lower():
        flash("Type the Online ID exactly to confirm deletion.", "error")
        return redirect(url_for("admin.users"))

    try:
        current_app.store.delete_user(target["user_id"])
    except StoreError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.users"))

    current_app.logger.info("%s deleted account %s", me["username"], target["username"])
    flash("%s has been deleted permanently." % target["username"], "success")
    return redirect(url_for("admin.users"))
