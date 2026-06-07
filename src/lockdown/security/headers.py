from __future__ import annotations

from typing import Any


def build_security_headers(config: Any) -> dict[str, str]:
    """Build the static security headers that apply to every response."""
    headers: dict[str, str] = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": str(config.get("FRAME_OPTIONS") or "DENY"),
        "Referrer-Policy": str(
            config.get("REFERRER_POLICY") or "strict-origin-when-cross-origin"
        ),
    }

    permissions = config.get("PERMISSIONS_POLICY")
    if permissions:
        headers["Permissions-Policy"] = str(permissions)

    hsts = _hsts_value(config)
    if hsts:
        headers["Strict-Transport-Security"] = hsts

    return headers


def _hsts_value(config: Any) -> str | None:
    seconds = config.get("HSTS_SECONDS")
    if not seconds or seconds <= 0:
        return None
    parts = [f"max-age={int(seconds)}"]
    if config.get("HSTS_INCLUDE_SUBDOMAINS"):
        parts.append("includeSubDomains")
    if config.get("HSTS_PRELOAD"):
        parts.append("preload")
    return "; ".join(parts)
