"""Public pages: landing, registration, sign in/out."""

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)

import passwords
from protocol import ProtocolError, RegistrationError, ShadnetClient
from security import (check_csrf, client_ip, current_user, limiter)

bp = Blueprint("public", __name__)


def validate_npid(npid: str):
    """Mirror ClientSession::IsValidNpid so we can explain the rule up front.

    The server re-checks this regardless; this only produces a better message
    than a bare 'invalid input'.
    """
    if len(npid) < 3 or len(npid) > 16:
        return "Online ID must be between 3 and 16 characters."
    for ch in npid:
        if not ch.isalnum() and ch not in "-_":
            return "Online ID may only contain letters, numbers, hyphens and underscores."
    if npid == "DeletedUser":
        return "That Online ID is reserved."
    return None


@bp.route("/")
def index():
    cfg = current_app.shadnet_config
    stats = None
    try:
        stats = current_app.store.counts()
    except Exception:
        stats = None
    return render_template("index.html", stats=stats, cfg=cfg, user=current_user())


@bp.route("/register", methods=["GET", "POST"])
def register():
    cfg = current_app.shadnet_config
    if not cfg.registration_enabled:
        return render_template("register_closed.html", cfg=cfg), 403

    # When the operator stores the key in webui.cfg the field is hidden and
    # the site supplies it; otherwise the visitor must know it.
    ask_for_key = not cfg.registration_secret_key

    form = {"npid": "", "email": ""}
    if request.method == "POST":
        check_csrf()
        form["npid"] = request.form.get("npid", "").strip()
        form["email"] = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        typed_key = request.form.get("secret_key", "").strip()

        ip = client_ip()
        if not limiter.check("register", ip, cfg.register_limit_per_hour, 3600):
            wait = limiter.retry_after("register", ip, 3600)
            flash("Too many registration attempts. Try again in %d minutes."
                  % max(1, wait // 60), "error")
            return render_template("register.html", cfg=cfg, form=form,
                                   ask_for_key=ask_for_key), 429

        error = validate_npid(form["npid"])
        if error is None and "@" not in form["email"]:
            error = "Enter a valid email address."
        if error is None and len(password) < cfg.min_password_length:
            error = "Password must be at least %d characters." % cfg.min_password_length
        if error is None and password != confirm:
            error = "The two passwords do not match."

        if error:
            flash(error, "error")
            return render_template("register.html", cfg=cfg, form=form,
                                   ask_for_key=ask_for_key), 400

        client = ShadnetClient(cfg.server_host, cfg.server_port)
        secret = cfg.registration_secret_key or typed_key
        try:
            client.register(form["npid"], password, form["email"], secret)
        except RegistrationError as exc:
            flash(str(exc), "error")
            return render_template("register.html", cfg=cfg, form=form,
                                   ask_for_key=ask_for_key), 400
        except ProtocolError as exc:
            current_app.logger.warning("registration transport failure: %s", exc)
            flash("The shadNet server is not reachable right now, so accounts "
                  "cannot be created. Try again later or tell an administrator.",
                  "error")
            return render_template("register.html", cfg=cfg, form=form,
                                   ask_for_key=ask_for_key), 503

        # Created by the server; make sure it shows a creation date in admin.
        row = current_app.store.get_user_by_username(form["npid"])
        if row is not None:
            try:
                current_app.store.touch_creation_timestamp(row["user_id"])
            except Exception:
                pass

        current_app.logger.info("account created via web: %s", form["npid"])
        flash("Account created. You can sign in now, and use these details "
              "in the emulator's shadNet settings.", "success")
        return redirect(url_for("public.login"))

    return render_template("register.html", cfg=cfg, form=form, ask_for_key=ask_for_key)


@bp.route("/login", methods=["GET", "POST"])
def login():
    cfg = current_app.shadnet_config
    if current_user() is not None:
        return redirect(url_for("account.overview"))

    username = ""
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        ip = client_ip()
        if not limiter.check("login", ip, cfg.login_limit_per_15min, 900):
            wait = limiter.retry_after("login", ip, 900)
            flash("Too many sign-in attempts. Try again in %d minutes."
                  % max(1, wait // 60), "error")
            return render_template("login.html", cfg=cfg, username=username), 429

        # Verified locally rather than through the protocol: CmdLogin updates
        # last_login and refuses with LoginAlreadyLoggedIn while the player is
        # in-game, which would lock them out of the website mid-session.
        user = current_app.store.get_user_by_username(username) if username else None
        ok = user is not None and passwords.verify_password(
            password, bytes(user["salt"]), bytes(user["hash"])
        )
        if not ok:
            # Same message either way, so this cannot enumerate usernames.
            flash("Incorrect Online ID or password.", "error")
            return render_template("login.html", cfg=cfg, username=username), 401
        if user["banned"]:
            flash("This account is banned. Contact an administrator.", "error")
            return render_template("login.html", cfg=cfg, username=username), 403

        session.clear()  # new session id on privilege change
        session["user_id"] = user["user_id"]
        nxt = request.args.get("next", "")
        if nxt.startswith("/") and not nxt.startswith("//"):
            return redirect(nxt)
        return redirect(url_for("account.overview"))

    return render_template("login.html", cfg=cfg, username=username)


@bp.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    session.clear()
    flash("Signed out.", "success")
    return redirect(url_for("public.index"))
