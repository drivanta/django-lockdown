from __future__ import annotations

from typing import Any

SECURE_DEFAULTS: dict[str, Any] = {
    "SESSION_COOKIE_SECURE": True,
    "SESSION_COOKIE_HTTPONLY": True,
    "SESSION_COOKIE_SAMESITE": "Lax",
    "CSRF_COOKIE_SECURE": True,
    "CSRF_COOKIE_HTTPONLY": True,
    "CSRF_COOKIE_SAMESITE": "Lax",
    "SECURE_SSL_REDIRECT": True,
    "SECURE_HSTS_SECONDS": 31536000,
    "SECURE_HSTS_INCLUDE_SUBDOMAINS": True,
    "SECURE_HSTS_PRELOAD": True,
    "SECURE_CONTENT_TYPE_NOSNIFF": True,
    "SECURE_REFERRER_POLICY": "strict-origin-when-cross-origin",
    "SECURE_PROXY_SSL_HEADER": ("HTTP_X_FORWARDED_PROTO", "https"),
    "X_FRAME_OPTIONS": "DENY",
}

LOCKDOWN_BASELINE: dict[str, Any] = {
    "RATE_LIMIT": {"requests": 120, "window": 60, "enabled": True},
    "BRUTE_FORCE": {"enabled": True, "max_attempts": 5, "lockout_seconds": 900},
    "BLOCK_SENSITIVE_PATHS": True,
}


def apply_secure_defaults(settings: dict[str, Any], *, force: bool = False) -> None:
    """Set production-grade security defaults on a settings dict in place."""
    for key, value in SECURE_DEFAULTS.items():
        if force or key not in settings:
            settings[key] = value

    existing = settings.get("LOCKDOWN") or {}
    merged: dict[str, Any] = {}
    for key, value in LOCKDOWN_BASELINE.items():
        if key in existing and isinstance(value, dict) and isinstance(existing[key], dict):
            merged[key] = {**value, **existing[key]}
        elif key in existing:
            merged[key] = existing[key]
        else:
            merged[key] = value
    for key, value in existing.items():
        if key not in merged:
            merged[key] = value
    settings["LOCKDOWN"] = merged
