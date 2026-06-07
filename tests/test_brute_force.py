from __future__ import annotations

from django.http import HttpResponse, HttpResponseRedirect
from django.test import RequestFactory

from lockdown.security.brute_force import BruteForceProtector
from lockdown.storage.cache_store import CacheStore


def _post(path: str = "/admin/login/", remote: str = "1.2.3.4"):
    return RequestFactory().post(path, REMOTE_ADDR=remote)


def _protector(**overrides):
    kwargs = {
        "store": CacheStore(),
        "max_attempts": 3,
        "lockout_seconds": 60,
        "login_paths": ["/admin/login/"],
    }
    kwargs.update(overrides)
    return BruteForceProtector(**kwargs)


def test_lockout_triggers_after_max_attempts() -> None:
    bf = _protector()
    request = _post()
    for _ in range(3):
        assert bf.check(request) is None
        bf.record(request, HttpResponse(status=200))
    response = bf.check(request)
    assert response is not None
    assert response.status_code == 429


def test_successful_login_clears_failures() -> None:
    bf = _protector()
    request = _post()
    bf.record(request, HttpResponse(status=200))
    bf.record(request, HttpResponse(status=200))
    bf.record(request, HttpResponseRedirect("/"))
    assert bf.check(request) is None


def test_non_login_paths_are_ignored() -> None:
    bf = _protector()
    request = RequestFactory().post("/", REMOTE_ADDR="1.2.3.4")
    for _ in range(10):
        bf.record(request, HttpResponse(status=200))
    assert bf.check(_post()) is None


def test_disabled_without_login_paths() -> None:
    bf = _protector(login_paths=[])
    assert bf.enabled is False
    assert bf.check(_post()) is None
