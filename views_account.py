"""Signed-in player pages: overview and self-serve password change."""

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)

import passwords
from security import check_csrf, current_user, login_required

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/")
@login_required
def overview():
    user = current_user()
    cfg = current_app.shadnet_config
    # account.token is the WebApi bearer credential; it is never rendered.
    return render_template("account.html", user=user, cfg=cfg)


@bp.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    user = current_user()
    cfg = current_app.shadnet_config

    if request.method == "POST":
        check_csrf()
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")

        error = None
        if not passwords.verify_password(current, bytes(user["salt"]), bytes(user["hash"])):
            error = "Your current password is not correct."
        elif len(new) < cfg.min_password_length:
            error = "New password must be at least %d characters." % cfg.min_password_length
        elif new != confirm:
            error = "The two new passwords do not match."
        elif new == current:
            error = "The new password must be different from the current one."

        if error:
            flash(error, "error")
            return render_template("password.html", user=user, cfg=cfg), 400

        salt = passwords.generate_salt()
        current_app.store.set_password(user["user_id"], passwords.hash_password(new, salt), salt)
        current_app.logger.info("password changed by user: %s", user["username"])

        # Force a fresh sign-in so any other session with the old password
        # cannot keep acting as this account.
        session.clear()
        flash("Password changed. Sign in again with your new password, and "
              "update it in the emulator's shadNet settings too.", "success")
        return redirect(url_for("public.login"))

    return render_template("password.html", user=user, cfg=cfg)
