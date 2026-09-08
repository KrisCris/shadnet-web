r"""shadNet web frontend -- entrypoint and application factory.

Run with:  run.bat        (or)   .venv\Scripts\python.exe app.py
Bind address and every other deployment knob come from webui.cfg.

The site keeps no state of its own beyond a session cookie: accounts, bans
and admin rights all live in shadNet, reached over its member and admin REST
APIs.
"""

import datetime
import logging
import os
import sys

from flask import Flask, render_template

from api import AdminApi, MemberApi
from config import Config, ConfigError
from security import csrf_token, current_user

HERE = os.path.dirname(os.path.abspath(__file__))


def create_app(config: Config = None) -> Flask:
    cfg = config or Config()

    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.secret_key = cfg.session_secret
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Not forcing Secure: this normally runs over plain HTTP on a private
        # network or tailnet. Behind an HTTPS reverse proxy, set it here.
        SESSION_COOKIE_SECURE=False,
        PERMANENT_SESSION_LIFETIME=datetime.timedelta(days=7),
        MAX_CONTENT_LENGTH=64 * 1024,
        BEHIND_REVERSE_PROXY=cfg.behind_proxy,
    )

    app.shadnet_config = cfg
    app.member_api = MemberApi(cfg.member_api_url, cfg.member_api_key)
    # None when no admin URL is configured; the admin blueprint refuses to run
    # in that case rather than failing per request.
    app.admin_api = AdminApi(cfg.admin_api_url, cfg.admin_api_key) if cfg.admin_enabled else None

    import views_account
    import views_admin
    import views_public

    app.register_blueprint(views_public.bp)
    app.register_blueprint(views_account.bp)
    app.register_blueprint(views_admin.bp)

    @app.template_filter("ts")
    def format_timestamp(value):
        """Render unix seconds; 'never' for a field the server left at zero."""
        if not value:
            return "never"
        try:
            return datetime.datetime.fromtimestamp(int(value)).strftime("%Y-%m-%d %H:%M")
        except (ValueError, OverflowError, OSError):
            return "?"

    def game_address():
        """What to tell players to type into the emulator.

        Falls back to the hostname this request arrived on, so a server whose
        public IP changes needs no configuration and can never advertise a
        stale one. request.host carries the port the *site* is served on, so
        take only the host part and pair it with the game port.
        """
        host = cfg.server_host
        if not host:
            # `request` is a proxy that raises outside a request rather than
            # being falsy, so ask before touching it.
            from flask import has_request_context, request
            if has_request_context():
                host = request.host.rsplit(":", 1)[0]
        return "%s:%d" % (host or "this server", cfg.server_port)

    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": csrf_token,
            "current_user": current_user,
            "site_name": cfg.site_name,
            "admin_contact": cfg.admin_contact,
            "admin_enabled": cfg.admin_enabled,
            "game_address": game_address,
        }

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        return resp

    @app.errorhandler(400)
    def bad_request(err):
        return render_template("error.html", code=400, title="Bad request",
                               message=getattr(err, "description", "")), 400

    @app.errorhandler(403)
    def forbidden(err):
        return render_template("error.html", code=403, title="Not allowed",
                               message=getattr(err, "description", "")), 403

    @app.errorhandler(404)
    def not_found(err):
        return render_template("error.html", code=404, title="Page not found",
                               message="That page does not exist."), 404

    @app.errorhandler(429)
    def too_many(err):
        return render_template("error.html", code=429, title="Slow down",
                               message="Too many attempts. Wait a little and retry."), 429

    @app.errorhandler(500)
    def server_error(err):
        app.logger.exception("unhandled error")
        return render_template("error.html", code=500, title="Something broke",
                               message="An internal error occurred. Check the console."), 500

    return app


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    try:
        cfg = Config()
    except ConfigError as exc:
        print("Configuration problem:\n  %s" % exc, file=sys.stderr)
        return 2

    app = create_app(cfg)

    # A quick reachability check, printed rather than fatal: the server may
    # simply not be up yet, and the site is useful the moment it is.
    from api import ApiError

    try:
        status = app.member_api.status()
        member_state = "ok, registration %s" % (
            "open" if status.get("registrationOpen") else "closed")
    except ApiError as exc:
        member_state = "NOT REACHABLE - %s" % exc

    print("")
    print("  %s" % cfg.site_name)
    print("  ------------------------------------------------------------")
    print("  URL         http://%s:%d" % (
        "127.0.0.1" if cfg.bind_host in ("0.0.0.0", "::") else cfg.bind_host, cfg.bind_port))
    print("  Reachable   %s" % cfg.describe_exposure())
    print("  Member API  %s  (%s)" % (cfg.member_api_url, member_state))
    print("  Admin API   %s" % (cfg.admin_api_url or "not configured - admin pages disabled"))
    print("  Game server %s  (shown to players, not connected to)"
          % ("%s:%d" % (cfg.server_host, cfg.server_port) if cfg.server_host
             else "port %d on whatever host players load the site from"
                  % cfg.server_port))
    print("  Secret key  %s" % (
        "supplied by the site" if cfg.registration_secret_key
        else "visitor must type it, if the server requires one"))
    print("  ------------------------------------------------------------")
    print("  Press Ctrl+C to stop.")
    print("")

    try:
        from waitress import serve
        serve(app, host=cfg.bind_host, port=cfg.bind_port, threads=8, ident=cfg.site_name)
    except ImportError:
        app.run(host=cfg.bind_host, port=cfg.bind_port, threaded=True, debug=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
