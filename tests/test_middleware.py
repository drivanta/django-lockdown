from __future__ import annotations

from lockdown.defaults import apply_secure_defaults


def test_default_response_has_security_headers(client, settings) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response["X-Content-Type-Options"] == "nosniff"
    assert response["X-Frame-Options"] == "DENY"
    assert response["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "Strict-Transport-Security" in response
    assert "Content-Security-Policy" in response


def test_sensitive_path_returns_404(client, settings) -> None:
    settings.LOCKDOWN = {
        "BLOCK_SENSITIVE_PATHS": True,
        "SENSITIVE_PATHS": ["/.env"],
    }
    response = client.get("/.env")
    assert response.status_code == 404


def test_admin_allowlist_blocks_unlisted_ip(client, settings) -> None:
    settings.LOCKDOWN = {"ADMIN_ALLOWLIST": ["10.0.0.1"]}
    response = client.get("/admin/", REMOTE_ADDR="9.9.9.9")
    assert response.status_code == 403


def test_admin_allowlist_permits_listed_ip(client, settings) -> None:
    settings.LOCKDOWN = {"ADMIN_ALLOWLIST": ["10.0.0.1"]}
    response = client.get("/admin/", REMOTE_ADDR="10.0.0.1")
    assert response.status_code == 200


def test_rate_limit_blocks_after_threshold(client, settings) -> None:
    settings.LOCKDOWN = {"RATE_LIMIT": {"requests": 2, "window": 60, "enabled": True}}
    assert client.get("/", REMOTE_ADDR="3.3.3.3").status_code == 200
    assert client.get("/", REMOTE_ADDR="3.3.3.3").status_code == 200
    assert client.get("/", REMOTE_ADDR="3.3.3.3").status_code == 429


def test_apply_secure_defaults_sets_cookie_flags() -> None:
    settings: dict = {}
    apply_secure_defaults(settings)
    assert settings["SESSION_COOKIE_SECURE"] is True
    assert settings["SESSION_COOKIE_HTTPONLY"] is True
    assert settings["CSRF_COOKIE_SECURE"] is True
    assert settings["SECURE_HSTS_SECONDS"] == 31536000
    assert settings["X_FRAME_OPTIONS"] == "DENY"
    assert "LOCKDOWN" in settings
    assert settings["LOCKDOWN"]["RATE_LIMIT"]["requests"] == 120


def test_apply_secure_defaults_preserves_user_values() -> None:
    settings = {"SESSION_COOKIE_SECURE": False, "LOCKDOWN": {"RATE_LIMIT": {"requests": 50}}}
    apply_secure_defaults(settings)
    assert settings["SESSION_COOKIE_SECURE"] is False
    assert settings["LOCKDOWN"]["RATE_LIMIT"]["requests"] == 50
    assert settings["LOCKDOWN"]["RATE_LIMIT"]["window"] == 60


def test_apply_secure_defaults_force_overrides() -> None:
    settings = {"SESSION_COOKIE_SECURE": False}
    apply_secure_defaults(settings, force=True)
    assert settings["SESSION_COOKIE_SECURE"] is True
