from __future__ import annotations

from collections.abc import Callable

from django.http import HttpRequest, HttpResponse

from lockdown.conf import Settings, get_settings
from lockdown.security.brute_force import BruteForceProtector
from lockdown.security.csp import ContentSecurityPolicy
from lockdown.security.headers import build_security_headers
from lockdown.security.ip_allowlist import AdminAllowlist
from lockdown.security.path_blocker import SensitivePathBlocker
from lockdown.security.rate_limit import RateLimiter
from lockdown.storage.cache_store import CacheStore


class LockdownMiddleware:
    """Single middleware that orchestrates every django-lockdown protection."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self._get_response = get_response
        self._config: Settings = get_settings()
        store = CacheStore(alias=str(self._config.get("CACHE_ALIAS") or "default"))

        self._path_blocker = SensitivePathBlocker.from_config(self._config)
        self._admin_allowlist = AdminAllowlist.from_config(self._config)
        self._rate_limiter = RateLimiter.from_config(self._config, store)
        self._brute_force = BruteForceProtector.from_config(self._config, store)
        self._csp = ContentSecurityPolicy.from_config(self._config)
        self._headers = build_security_headers(self._config)

    def __call__(self, request: HttpRequest) -> HttpResponse:
        early = self._pre_response(request)
        if early is not None:
            return self._decorate(early)

        response = self._get_response(request)
        self._brute_force.record(request, response)
        return self._decorate(response)

    def _pre_response(self, request: HttpRequest) -> HttpResponse | None:
        for check in (
            self._path_blocker.check,
            self._admin_allowlist.check,
            self._brute_force.check,
            self._rate_limiter.check,
        ):
            response = check(request)
            if response is not None:
                return response
        return None

    def _decorate(self, response: HttpResponse) -> HttpResponse:
        for name, value in self._headers.items():
            response.setdefault(name, value)
        if self._csp is not None:
            response.setdefault(self._csp.header_name, self._csp.header_value())
        return response
