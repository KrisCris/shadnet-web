"""Deployment configuration for the shadNet web frontend.

Everything that decides *who can reach this site* lives in webui.cfg, never
in code.  Host defaults to 127.0.0.1: the site is private until the operator
deliberately widens it.
"""

import configparser
import os
import secrets

HERE = os.path.dirname(os.path.abspath(__file__))
# SHADNET_WEB_CONFIG lets you point at an alternate config -- used by the
# test suite to run against a throwaway server and database.
CONFIG_PATH = os.environ.get("SHADNET_WEB_CONFIG") or os.path.join(HERE, "webui.cfg")
INSTANCE_DIR = os.path.join(HERE, "instance")


class ConfigError(Exception):
    pass


# Environment overrides, so the site can be driven entirely from docker-compose
# without baking a config file into the image. An env var always wins over the
# same key in webui.cfg.
ENV_OVERRIDES = {
    ("web", "Host"): "SHADNET_WEB_HOST",
    ("web", "Port"): "SHADNET_WEB_PORT",
    ("web", "SiteName"): "SHADNET_WEB_SITE_NAME",
    ("web", "AdminContact"): "SHADNET_WEB_ADMIN_CONTACT",
    ("web", "BehindReverseProxy"): "SHADNET_WEB_BEHIND_PROXY",
    ("shadnet", "DatabasePath"): "SHADNET_DB_PATH",
    ("shadnet", "Host"): "SHADNET_SERVER_HOST",
    ("shadnet", "Port"): "SHADNET_SERVER_PORT",
    ("shadnet", "RegistrationSecretKey"): "SHADNET_REGISTRATION_KEY",
    ("policy", "RegistrationEnabled"): "SHADNET_REGISTRATION_ENABLED",
    ("policy", "MinPasswordLength"): "SHADNET_MIN_PASSWORD_LENGTH",
    ("policy", "RegisterLimitPerHour"): "SHADNET_REGISTER_LIMIT_PER_HOUR",
    ("policy", "LoginLimitPer15Min"): "SHADNET_LOGIN_LIMIT_PER_15MIN",
}


class Config:
    def __init__(self, path: str = None):
        path = path or CONFIG_PATH
        if not os.path.exists(path):
            raise ConfigError(
                "Config file not found: %s\n"
                "Copy webui.cfg.example to webui.cfg and edit it." % path
            )
        # interpolation=None so '%' in passwords/paths is not special.
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(path, encoding="utf-8")
        self._cp = cp
        self.path = path

        # [web] -- exposure.  Loopback unless the operator says otherwise.
        self.bind_host = self._get("web", "Host", "127.0.0.1")
        self.bind_port = self._get_int("web", "Port", 8080)
        self.site_name = self._get("web", "SiteName", "shadNet")
        self.admin_contact = self._get("web", "AdminContact", "")
        self.behind_proxy = self._get_bool("web", "BehindReverseProxy", False)

        # [shadnet] -- where the server and its database live.
        self.db_path = self._get("shadnet", "DatabasePath", "")
        if not self.db_path:
            raise ConfigError("shadnet.DatabasePath must be set in %s" % path)
        self.db_path = os.path.abspath(os.path.expandvars(self.db_path))
        self.server_host = self._get("shadnet", "Host", "127.0.0.1")
        self.server_port = self._get_int("shadnet", "Port", 31313)
        # If set, the site supplies the key itself and never shows the field.
        # If empty, the registration form asks the visitor for it.
        self.registration_secret_key = self._get("shadnet", "RegistrationSecretKey", "")

        # [policy]
        self.registration_enabled = self._get_bool("policy", "RegistrationEnabled", True)
        self.min_password_length = self._get_int("policy", "MinPasswordLength", 8)
        self.register_limit_per_hour = self._get_int("policy", "RegisterLimitPerHour", 10)
        self.login_limit_per_15min = self._get_int("policy", "LoginLimitPer15Min", 20)

        self.session_secret = self._load_or_create_session_secret()

    def _get(self, section, key, default):
        env_name = ENV_OVERRIDES.get((section, key))
        if env_name:
            env_value = os.environ.get(env_name)
            if env_value is not None and env_value.strip() != "":
                return env_value.strip()
        try:
            return self._cp.get(section, key).strip()
        except (configparser.NoSectionError, configparser.NoOptionError):
            return default

    def _get_int(self, section, key, default):
        raw = self._get(section, key, None)
        if raw in (None, ""):
            return default
        try:
            return int(raw)
        except ValueError:
            raise ConfigError("%s.%s must be a whole number, got %r" % (section, key, raw))

    def _get_bool(self, section, key, default):
        raw = self._get(section, key, None)
        if raw in (None, ""):
            return default
        return raw.strip().lower() in ("1", "true", "yes", "on")

    def _load_or_create_session_secret(self) -> bytes:
        """Persist a session key so restarts don't log everyone out."""
        os.makedirs(INSTANCE_DIR, exist_ok=True)
        key_path = os.path.join(INSTANCE_DIR, "session.key")
        if os.path.exists(key_path):
            with open(key_path, "rb") as fh:
                data = fh.read().strip()
            if len(data) >= 32:
                return data
        data = secrets.token_bytes(48)
        with open(key_path, "wb") as fh:
            fh.write(data)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return data

    def describe_exposure(self) -> str:
        if self.bind_host in ("127.0.0.1", "localhost", "::1"):
            return "loopback only (this machine)"
        if self.bind_host in ("0.0.0.0", "::"):
            return "ALL interfaces - reachable by anyone who can route to this host"
        return "interface %s" % self.bind_host
