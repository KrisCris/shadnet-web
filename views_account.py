"""Signed-in player pages: overview and self-serve password change."""

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)

from api import ApiError
from security import (MEMBER_TOKEN_KEY, check_csrf, current_user,
                      login_required, member_api)

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/")
@login_required
def overview():
    return render_template("account.html", user=current_user(),
                           cfg=current_app.shadnet_config)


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

        # The server checks the current password itself, and counts a wrong
        # one towards its throttle. These checks are only about the parts it
        # cannot know: that the member typed the new password the same way
        # twice, and that it is actually a change.
        error = None
        if len(new) < cfg.min_password_length:
            error = "New password must be at least %d characters." % cfg.min_password_length
        elif new != confirm:
            error = "The two new passwords do not match."
        elif new == current:
            error = "The new password must be different from the current one."
        if error:
            flash(error, "error")
            return render_template("password.html", user=user, cfg=cfg), 400

        try:
            member_api().set_password(
                session[MEMBER_TOKEN_KEY], current, new)
        except ApiError as exc:
            flash(str(exc), "error")
            return render_template("password.html", user=user, cfg=cfg), (
                503 if exc.is_unreachable else 400)

        current_app.logger.info("password changed by user: %s", user["npid"])
        # The server revokes this member's tokens on a password change, so the
        # session is already dead; clear it rather than show pages that would
        # fail on the next click.
        session.clear()
        flash("Password changed. Sign in again with your new password, and "
              "update it in the emulator's shadNet settings too.", "success")
        return redirect(url_for("public.login"))

    return render_template("password.html", user=user, cfg=cfg)
