"""Administrator pages: user list, ban, promote, kick, delete, password reset.

Every action goes through shadNet's admin API with a token issued to the
signed-in administrator, so the server records who did what in its audit log.
That is the reason for the separate unlock step: a single shared API key would
make every entry in that log look identical.
"""

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)

from api import ApiError
from security import (ADMIN_TOKEN_KEY, admin_api, admin_required, admin_token,
                      check_csrf, current_user)

bp = Blueprint("admin", __name__, url_prefix="/admin")

PAGE_SIZE = 100


def _redirect_back():
    """Back to the list, keeping the search and page the admin was looking at."""
    return redirect(url_for("admin.users",
                            q=request.form.get("q", ""),
                            offset=request.form.get("offset", "") or None))


def _target_id():
    try:
        return int(request.form.get("user_id", ""))
    except (TypeError, ValueError):
        return None


def _act(description, call):
    """Run one admin API call, turning failures into a flash message.

    Returns (result, response): exactly one is None. A non-None response is
    what the view must return.
    """
    try:
        result = call(admin_token())
    except ApiError as exc:
        if exc.status in (401, 403):
            # The admin token expired mid-session. Send them back through the
            # unlock page rather than showing a bare 'unauthorized'.
            session.pop(ADMIN_TOKEN_KEY, None)
            flash("Your admin session expired. Confirm your password again.", "error")
            return None, redirect(url_for("admin.unlock", next=url_for("admin.users")))
        flash(str(exc), "error")
        return None, _redirect_back()
    current_app.logger.info("admin %s: %s", current_user()["npid"], description)
    return result, None


@bp.route("/unlock", methods=["GET", "POST"])
def unlock():
    """Confirm the signed-in admin's password to obtain an admin token.

    Only offered to accounts /member/v1/me reports as admins. A blind attempt
    would count towards the admin API's per-peer failure limit, and every
    member reaches that API through this one site.
    """
    cfg = current_app.shadnet_config
    user = current_user()
    if user is None:
        flash("Please sign in first.", "error")
        return redirect(url_for("public.login", next=request.path))
    if not user.get("admin"):
        flash("This account does not have administrator rights.", "error")
        return redirect(url_for("account.overview"))
    if not cfg.admin_enabled:
        return render_template("error.html", code=403, title="Not available",
                               message="This site was not configured with an "
                                       "admin API URL."), 403

    nxt = request.args.get("next", "") or url_for("admin.users")
    if request.method == "POST":
        check_csrf()
        password = request.form.get("password", "")
        try:
            result = admin_api().login(user["npid"], password)
        except ApiError as exc:
            flash(str(exc), "error")
            return render_template("admin_unlock.html", cfg=cfg, user=user, next=nxt), (
                503 if exc.is_unreachable else 401)
        session[ADMIN_TOKEN_KEY] = result["token"]
        current_app.logger.info("admin unlocked: %s", user["npid"])
        if nxt.startswith("/") and not nxt.startswith("//"):
            return redirect(nxt)
        return redirect(url_for("admin.users"))

    return render_template("admin_unlock.html", cfg=cfg, user=user, next=nxt)


@bp.route("/lock", methods=["POST"])
@admin_required
def lock():
    """Drop the admin token but stay signed in as a member."""
    check_csrf()
    try:
        admin_api().logout(admin_token())
    except ApiError as exc:
        current_app.logger.info("admin logout failed: %s", exc)
    session.pop(ADMIN_TOKEN_KEY, None)
    flash("Admin tools locked.", "success")
    return redirect(url_for("account.overview"))


@bp.route("/")
@admin_required
def users():
    search = request.args.get("q", "").strip()
    try:
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        offset = 0

    api, token = admin_api(), admin_token()
    try:
        listing = api.users(token, search=search, limit=PAGE_SIZE, offset=offset)
        overview = api.overview(token)
    except ApiError as exc:
        if exc.status in (401, 403):
            session.pop(ADMIN_TOKEN_KEY, None)
            return redirect(url_for("admin.unlock", next=url_for("admin.users")))
        return render_template("error.html", code=503, title="Admin API unavailable",
                               message=str(exc)), 503

    total = listing.get("total", 0)
    return render_template(
        "admin.html",
        users=listing.get("users", []),
        total=total,
        offset=offset,
        page_size=PAGE_SIZE,
        has_prev=offset > 0,
        has_next=offset + PAGE_SIZE < total,
        search=search,
        me=current_user(),
        cfg=current_app.shadnet_config,
        stats=overview,
        # Popped from the session so a generated password is shown exactly
        # once and never appears in a URL, access log or browser history.
        reset_result=session.pop("reset_for", ""),
        reset_password=session.pop("reset_pw", ""),
    )


@bp.route("/ban", methods=["POST"])
@admin_required
def ban():
    check_csrf()
    target_id, npid = _target_id(), request.form.get("npid", "")
    if target_id is None:
        flash("No such account.", "error")
        return _redirect_back()

    banned = request.form.get("action") == "ban"
    reason = request.form.get("reason", "").strip()
    # The server refuses to let an admin ban themselves, so that rule is not
    # repeated here; a second copy would only be somewhere for it to go stale.
    _, failed = _act("%s %s" % ("banned" if banned else "unbanned", npid),
                     lambda t: admin_api().set_banned(t, target_id, banned, reason))
    if failed is not None:
        return failed
    flash("%s has been %s." % (npid, "banned" if banned else "unbanned"), "success")
    return _redirect_back()


@bp.route("/admin-flag", methods=["POST"])
@admin_required
def admin_flag():
    check_csrf()
    target_id, npid = _target_id(), request.form.get("npid", "")
    if target_id is None:
        flash("No such account.", "error")
        return _redirect_back()

    make_admin = request.form.get("action") == "promote"
    reason = request.form.get("reason", "").strip()
    _, failed = _act("%s %s" % ("promoted" if make_admin else "demoted", npid),
                     lambda t: admin_api().set_admin(t, target_id, make_admin, reason))
    if failed is not None:
        return failed
    flash("%s is %s an administrator. Note this also lets them delete other "
          "accounts from inside the game." % (npid, "now" if make_admin else "no longer"),
          "success")
    return _redirect_back()


@bp.route("/kick", methods=["POST"])
@admin_required
def kick():
    check_csrf()
    target_id, npid = _target_id(), request.form.get("npid", "")
    if target_id is None:
        flash("No such account.", "error")
        return _redirect_back()

    result, failed = _act("kicked %s" % npid,
                          lambda t: admin_api().kick(t, target_id))
    if failed is not None:
        return failed
    flash("%s has been disconnected." % npid if result.get("kicked")
          else "%s was not connected." % npid, "success")
    return _redirect_back()


@bp.route("/reset-password", methods=["POST"])
@admin_required
def reset_password():
    check_csrf()
    target_id, npid = _target_id(), request.form.get("npid", "")
    if target_id is None:
        flash("No such account.", "error")
        return _redirect_back()

    # Sending no password asks the server to generate one, so the value is made
    # where the hash is written rather than travelling across two hops.
    result, failed = _act("reset the password for %s" % npid,
                          lambda t: admin_api().set_password(t, target_id))
    if failed is not None:
        return failed

    # Handed over via the session, not the URL: query strings end up in server
    # logs, browser history and Referer headers.
    session["reset_for"] = npid
    session["reset_pw"] = result.get("password", "")
    if result.get("kicked"):
        flash("%s was signed out of the game by the reset." % npid, "success")
    return _redirect_back()


@bp.route("/delete", methods=["POST"])
@admin_required
def delete():
    check_csrf()
    target_id, npid = _target_id(), request.form.get("npid", "")
    if target_id is None:
        flash("No such account.", "error")
        return _redirect_back()

    typed = request.form.get("confirm_username", "").strip()
    if typed.lower() != npid.lower():
        flash("Type the Online ID exactly to confirm deletion.", "error")
        return _redirect_back()

    _, failed = _act("deleted account %s" % npid,
                     lambda t: admin_api().delete_user(t, target_id))
    if failed is not None:
        return failed
    flash("%s has been deleted permanently." % npid, "success")
    return _redirect_back()


@bp.route("/audit")
@admin_required
def audit():
    try:
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        offset = 0
    try:
        page = admin_api().audit(admin_token(), limit=50, offset=offset)
    except ApiError as exc:
        if exc.status in (401, 403):
            session.pop(ADMIN_TOKEN_KEY, None)
            return redirect(url_for("admin.unlock", next=url_for("admin.audit")))
        return render_template("error.html", code=503, title="Admin API unavailable",
                               message=str(exc)), 503
    # The endpoint returns entries and no count, so "is there a next page" is
    # answered by whether this one came back full.
    entries = page.get("entries", [])
    return render_template("audit.html", cfg=current_app.shadnet_config,
                           me=current_user(), entries=entries, offset=offset,
                           page_size=50, has_prev=offset > 0,
                           has_next=len(entries) == 50)
