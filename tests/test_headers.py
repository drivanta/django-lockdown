from __future__ import annotations

from lockdown.conf import Settings
from lockdown.security.headers import build_security_headers


def test_default_headers_include_baseline() -> None:
    headers = build_security_headers(Settings())
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "Permissions-Policy" in headers


def test_hsts_built_from_seconds() -> None:
    headers = build_security_headers(
        Settings({"HSTS_SECONDS": 3600, "HSTS_INCLUDE_SUBDOMAINS": True, "HSTS_PRELOAD": False})
    )
    assert headers["Strict-Transport-Security"] == "max-age=3600; includeSubDomains"


def test_hsts_omitted_when_zero() -> None:
    headers = build_security_headers(Settings({"HSTS_SECONDS": 0}))
    assert "Strict-Transport-Security" not in headers


def test_frame_options_override() -> None:
    headers = build_security_headers(Settings({"FRAME_OPTIONS": "SAMEORIGIN"}))
    assert headers["X-Frame-Options"] == "SAMEORIGIN"
