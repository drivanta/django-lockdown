from __future__ import annotations

from django.test import RequestFactory

from lockdown.security.path_blocker import SensitivePathBlocker


def _get(path: str):
    return RequestFactory().get(path)


def test_blocks_exact_match() -> None:
    blocker = SensitivePathBlocker(paths=["/.env"])
    response = blocker.check(_get("/.env"))
    assert response is not None
    assert response.status_code == 404


def test_blocks_prefix() -> None:
    blocker = SensitivePathBlocker(paths=["/wp-admin"])
    response = blocker.check(_get("/wp-admin/setup-config.php"))
    assert response is not None
    assert response.status_code == 404


def test_passes_unrelated_path() -> None:
    blocker = SensitivePathBlocker(paths=["/.env"])
    assert blocker.check(_get("/api/users")) is None


def test_disabled_blocker_passes_everything() -> None:
    blocker = SensitivePathBlocker(paths=["/.env"], enabled=False)
    assert blocker.check(_get("/.env")) is None
