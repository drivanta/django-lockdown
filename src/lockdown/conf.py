from __future__ import annotations

from typing import Any

from django.conf import settings as django_settings

DEFAULTS: dict[str, Any] = {
    "RATE_LIMIT": {"requests": 120, "window": 60, "enabled": True},
    "ADMIN_ALLOWLIST": [],
    "ADMIN_URL_PREFIX": "/admin/",
    "BRUTE_FORCE": {
        "enabled": True,
        "max_attempts": 5,
        "lockout_seconds": 900,
        "login_paths": ["/admin/login/", "/accounts/login/"],
    },
    "CSP": {
        "default_src": ["'self'"],
        "script_src": ["'self'"],
        "style_src": ["'self'"],
        "img_src": ["'self'", "data:"],
        "font_src": ["'self'"],
        "connect_src": ["'self'"],
        "frame_ancestors": ["'none'"],
        "base_uri": ["'self'"],
        "form_action": ["'self'"],
        "object_src": ["'none'"],
    },
    "CSP_REPORT_ONLY": False,
    "BLOCK_SENSITIVE_PATHS": True,
    "SENSITIVE_PATHS": [
        "/.env",
        "/.git",
        "/.git/config",
        "/wp-admin",
        "/wp-login.php",
        "/phpmyadmin",
        "/xmlrpc.php",
        "/.aws/credentials",
        "/config.php",
    ],
    "HSTS_SECONDS": 31536000,
    "HSTS_INCLUDE_SUBDOMAINS": True,
    "HSTS_PRELOAD": True,
    "FRAME_OPTIONS": "DENY",
    "REFERRER_POLICY": "strict-origin-when-cross-origin",
    "PERMISSIONS_POLICY": "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=()",
    "CACHE_ALIAS": "default",
    "TRUSTED_PROXIES": [],
    "EXEMPT_PATHS": [],
}


class Settings:
    """Lazy view over django.conf.settings.LOCKDOWN merged with defaults."""

    def __init__(self, user_settings: dict[str, Any] | None = None) -> None:
        self._override = user_settings

    def _user(self) -> dict[str, Any]:
        if self._override is not None:
            return self._override
        return getattr(django_settings, "LOCKDOWN", {}) or {}

    def get(self, key: str) -> Any:
        user = self._user()
        if key not in DEFAULTS:
            return user.get(key)
        default = DEFAULTS[key]
        if key not in user:
            return default
        value = user[key]
        if isinstance(default, dict) and isinstance(value, dict):
            return {**default, **value}
        return value

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return self.get(name)


def get_settings() -> Settings:
    """Return a fresh Settings view; cheap, do not cache across requests."""
    return Settings()
