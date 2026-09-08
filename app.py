r"""shadNet web frontend -- entrypoint and application factory.

Run with:  run.bat        (or)   .venv\Scripts\python.exe app.py
Bind address and every other deployment knob come from webui.cfg.
"""

import datetime
import logging
import os
import sys

from flask import Flask, render_template

from config import Config, ConfigError
from security import csrf_token, current_user
from store import Store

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
    app.store = Store(cfg.db_path)

    import views_account
    import views_admin
    import views_public

    app.register_blueprint(views_public.bp)
    app.register_blueprint(views_account.bp)
    app.register_blueprint(views_admin.bp)

    @app.template_filter("ts")
    def format_timestamp(value):
        """Render account_timestamp unix seconds; blank for never-logged-in."""
        if not value:
            return "never"
        try:
            return datetime.datetime.fromtimestamp(int(value)).strftime("%Y-%m-%d %H:%M")
        except (ValueError, OverflowError, OSError):
            return "?"

    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": csrf_token,
            "current_user": current_user,
            "site_name": cfg.site_name,
            "admin_contact": cfg.admin_contact,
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

    if not os.path.exists(cfg.db_path):
        print("Warning: shadNet database not found at\n  %s\n"
              "Start shadnet.exe once to create it, or fix DatabasePath in webui.cfg.\n"
              % cfg.db_path, file=sys.stderr)

    app = create_app(cfg)

    print("")
    print("  %s" % cfg.site_name)
    print("  ------------------------------------------------------------")
    print("  URL         http://%s:%d" % (
        "127.0.0.1" if cfg.bind_host in ("0.0.0.0", "::") else cfg.bind_host, cfg.bind_port))
    print("  Reachable   %s" % cfg.describe_exposure())
    print("  Database    %s" % cfg.db_path)
    print("  shadNet     %s:%d" % (cfg.server_host, cfg.server_port))
    print("  Register    %s" % (
        "enabled" if cfg.registration_enabled else "DISABLED",))
    print("  Secret key  %s" % (
        "supplied by the site" if cfg.registration_secret_key else "visitor must type it"))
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
