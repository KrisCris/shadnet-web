"""Public pages: landing, registration, sign in/out."""

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)

from api import ApiError
from security import (ADMIN_TOKEN_KEY, MEMBER_TOKEN_KEY, admin_api,
                      check_csrf, client_ip, csrf_token, current_user,
                      limiter, member_api)

bp = Blueprint("public", __name__)


def validate_npid(npid: str):
    """Mirror the server's ValidNpid so we can explain the rule up front.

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


def server_status():
    """Ask the server what registration requires, tolerating an outage.

    Whether an invite key is needed is the server's setting, not ours: a site
    that kept its own copy would eventually disagree with it and show a field
    nobody has to fill in, or hide one that is mandatory. Whether the site
    offers sign-ups at all is separate, and is [policy] RegistrationEnabled.
    """
    try:
        return member_api().status(), None
    except ApiError as exc:
        return None, exc


@bp.route("/")
def index():
    cfg = current_app.shadnet_config
    status, outage = server_status()
    return render_template("index.html", cfg=cfg, user=current_user(),
                           status=status, outage=outage)


@bp.route("/register", methods=["GET", "POST"])
def register():
    cfg = current_app.shadnet_config
    # Our own switch first: a closed sign-up page is the honest answer even
    # while the server is down, and it does not need the server to say so.
    if not cfg.registration_enabled:
        return render_template("register_closed.html", cfg=cfg), 403
    status, outage = server_status()
    if outage is not None:
        return render_template("error.html", code=503, title="Server unavailable",
                               message=str(outage)), 503

    # The server decides whether a key is needed. When it is and the operator
    # put the key in webui.cfg, the site supplies it and never shows the field.
    # (registrationOpen is not the same question: the server reports it false
    # whenever a key is required, which is exactly when this form is useful.)
    ask_for_key = (status.get("registrationKeyRequired", False)
                   and not cfg.registration_secret_key)

    form = {"npid": "", "email": ""}
    page = lambda code: (render_template("register.html", cfg=cfg, form=form,
                                         ask_for_key=ask_for_key), code)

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
            return page(429)

        error = validate_npid(form["npid"])
        if error is None and "@" not in form["email"]:
            error = "Enter a valid email address."
        if error is None and len(password) < cfg.min_password_length:
            error = "Password must be at least %d characters." % cfg.min_password_length
        if error is None and password != confirm:
            error = "The two passwords do not match."
        if error:
            flash(error, "error")
            return page(400)

        try:
            member_api().register(
                form["npid"], form["email"], password,
                cfg.registration_secret_key or typed_key)
        except ApiError as exc:
            flash(str(exc), "error")
            current_app.logger.info("registration refused for %r: %s", form["npid"], exc)
            return page(503 if exc.is_unreachable else 400)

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

        try:
            result = member_api().login(username, password)
        except ApiError as exc:
            # The server distinguishes bad credentials from a ban and from its
            # own throttle; pass its wording through rather than inventing our
            # own, so the two never drift apart.
            flash(str(exc), "error")
            return render_template("login.html", cfg=cfg, username=username), (
                503 if exc.is_unreachable else 401)

        # New session id on privilege change, keeping the CSRF token so an
        # already-rendered form in another tab does not break.
        token = csrf_token()
        session.clear()
        session["csrf_token"] = token
        session[MEMBER_TOKEN_KEY] = result["token"]
        session.permanent = True

        nxt = request.args.get("next", "")
        if nxt.startswith("/") and not nxt.startswith("//"):
            return redirect(nxt)
        return redirect(url_for("account.overview"))

    return render_template("login.html", cfg=cfg, username=username)


@bp.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    # Best effort: tell the server to drop both tokens now rather than leaving
    # them valid until they expire. A failure here must not block signing out.
    for key, api in ((MEMBER_TOKEN_KEY, member_api()),
                     (ADMIN_TOKEN_KEY, admin_api())):
        token = session.get(key)
        if token and api is not None:
            try:
                api.logout(token)
            except ApiError as exc:
                current_app.logger.info("logout call failed (%s): %s", key, exc)
    session.clear()
    flash("Signed out.", "success")
    return redirect(url_for("public.index"))
