"""Deployment configuration for the shadNet web frontend.

Everything that decides *who can reach this site* lives in webui.cfg, never
in code.  Host defaults to 127.0.0.1: the site is private until the operator
deliberately widens it.

The site talks to shadNet over its two REST APIs and holds no database
handle of its own, so what it needs from the operator is a base URL and an
API key for each.
"""

import configparser
import os
import secrets

HERE = os.path.dirname(os.path.abspath(__file__))
# SHADNET_WEB_CONFIG lets you point at an alternate config -- used by the
# test suite to run against a throwaway server.
CONFIG_PATH = os.environ.get("SHADNET_WEB_CONFIG") or os.path.join(HERE, "webui.cfg")
INSTANCE_DIR = os.environ.get("SHADNET_WEB_INSTANCE") or os.path.join(HERE, "instance")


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
    ("shadnet", "MemberApiUrl"): "SHADNET_MEMBER_API_URL",
    ("shadnet", "MemberApiKey"): "SHADNET_MEMBER_API_KEY",
    ("shadnet", "AdminApiUrl"): "SHADNET_ADMIN_API_URL",
    ("shadnet", "AdminApiKey"): "SHADNET_ADMIN_API_KEY",
    ("shadnet", "Host"): "SHADNET_SERVER_HOST",
    ("shadnet", "Port"): "SHADNET_SERVER_PORT",
    ("shadnet", "RegistrationSecretKey"): "SHADNET_REGISTRATION_KEY",
    ("policy", "RegistrationEnabled"): "SHADNET_REGISTRATION_ENABLED",
    ("policy", "MinPasswordLength"): "SHADNET_MIN_PASSWORD_LENGTH",
    ("policy", "RegisterLimitPerHour"): "SHADNET_REGISTER_LIMIT_PER_HOUR",
    ("policy", "LoginLimitPer15Min"): "SHADNET_LOGIN_LIMIT_PER_15MIN",
}

# The one setting with no sensible default; its presence in the environment is
# how we recognise a container configured entirely from docker-compose.
REQUIRED_ENV = ENV_OVERRIDES[("shadnet", "MemberApiUrl")]


class Config:
    def __init__(self, path: str = None):
        path = path or CONFIG_PATH
        # interpolation=None so '%' in keys and passwords is not special.
        cp = configparser.ConfigParser(interpolation=None)
        if os.path.exists(path):
            cp.read(path, encoding="utf-8")
            self.path = path
        elif os.environ.get(REQUIRED_ENV):
            # No file, but the environment supplies the one setting that has no
            # default. This is the container case: docker-compose passes every
            # value, so baking a webui.cfg into the image would only give the
            # operator a second place to look.
            self.path = "the environment"
        else:
            raise ConfigError(
                "Config file not found: %s\n"
                "Copy webui.cfg.example to webui.cfg and edit it,\n"
                "or set %s to configure from the environment instead."
                % (path, REQUIRED_ENV)
            )
        self._cp = cp

        # [web] -- exposure.  Loopback unless the operator says otherwise.
        self.bind_host = self._get("web", "Host", "127.0.0.1")
        self.bind_port = self._get_int("web", "Port", 8080)
        self.site_name = self._get("web", "SiteName", "shadNet")
        self.admin_contact = self._get("web", "AdminContact", "")
        self.behind_proxy = self._get_bool("web", "BehindReverseProxy", False)

        # [shadnet] -- the two REST APIs.
        self.member_api_url = self._get("shadnet", "MemberApiUrl", "").rstrip("/")
        if not self.member_api_url:
            raise ConfigError(
                "shadnet.MemberApiUrl must be set in %s.\n"
                "It is the base URL of shadNet's member API, e.g. "
                "http://127.0.0.1:31360 -- and the server needs "
                "MemberApiEnabled=true for it to answer." % self.path
            )
        self.member_api_key = self._get("shadnet", "MemberApiKey", "")
        # Optional: without it the site still works, minus every admin page.
        self.admin_api_url = self._get("shadnet", "AdminApiUrl", "").rstrip("/")
        self.admin_api_key = self._get("shadnet", "AdminApiKey", "")

        # Shown on the landing page so players know what to type into the
        # emulator. Not used to connect: the site never speaks the game
        # protocol.
        #
        # Empty is the useful default. The site then shows whichever hostname
        # the visitor reached it on, which is right whenever the site and the
        # game server are the same machine -- and it cannot go stale on a
        # dynamic IP the way a written-down address does. Set it only when the
        # game server is somewhere the website is not.
        self.server_host = self._get("shadnet", "Host", "")
        self.server_port = self._get_int("shadnet", "Port", 31313)
        # If set, the site supplies the key itself and never shows the field.
        # If empty, the registration form asks the visitor for it -- but only
        # when the server says a key is required, which /member/v1/status
        # reports at runtime.
        self.registration_secret_key = self._get("shadnet", "RegistrationSecretKey", "")

        # [policy] -- limits this site applies before it calls the API at all.
        # The server has its own per-peer throttles; these exist so obvious
        # abuse never reaches it.
        #
        # RegistrationEnabled is this site's switch, not a mirror of a server
        # setting: shadNet has none. Its /member/v1/status reports only whether
        # an invite key is required, so closing sign-ups without restarting the
        # server has to happen here.
        self.registration_enabled = self._get_bool("policy", "RegistrationEnabled", True)
        self.min_password_length = self._get_int("policy", "MinPasswordLength", 8)
        self.register_limit_per_hour = self._get_int("policy", "RegisterLimitPerHour", 10)
        self.login_limit_per_15min = self._get_int("policy", "LoginLimitPer15Min", 20)

        self.session_secret = self._load_or_create_session_secret()

    @property
    def admin_enabled(self) -> bool:
        """Whether this deployment offers the admin pages at all."""
        return bool(self.admin_api_url)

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
