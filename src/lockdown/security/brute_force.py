from __future__ import annotations

from typing import Any

from django.http import HttpRequest, HttpResponse

from lockdown.security.ip_allowlist import client_ip
from lockdown.storage.base import Store


class LoginLocked(HttpResponse):
    status_code = 429

    def __init__(self, retry_after: int) -> None:
        super().__init__("Too many failed login attempts.", content_type="text/plain")
        self["Retry-After"] = str(retry_after)


class BruteForceProtector:
    """Throttles repeated failed logins from the same IP with growing lockouts."""

    def __init__(
        self,
        store: Store,
        max_attempts: int,
        lockout_seconds: int,
        login_paths: list[str],
        enabled: bool = True,
        trusted_proxies: list[str] | None = None,
        key_prefix: str = "lockdown:bf",
    ) -> None:
        self._store = store
        self._max_attempts = max(1, int(max_attempts))
        self._lockout = max(1, int(lockout_seconds))
        self._login_paths = tuple(login_paths or [])
        self._enabled = enabled and bool(self._login_paths)
        self._trusted_proxies = list(trusted_proxies or [])
        self._key_prefix = key_prefix

    @property
    def enabled(self) -> bool:
        return self._enabled

    def check(self, request: HttpRequest) -> HttpResponse | None:
        if not self._enabled or not self._is_login(request):
            return None
        ip = client_ip(request, self._trusted_proxies) or "unknown"
        lock = self._store.get(self._lock_key(ip))
        if lock:
            return LoginLocked(retry_after=self._lockout)
        return None

    def record(self, request: HttpRequest, response: HttpResponse) -> None:
        if not self._enabled or not self._is_login(request):
            return
        if request.method != "POST":
            return
        ip = client_ip(request, self._trusted_proxies) or "unknown"
        if _login_succeeded(response):
            self._store.delete(self._fail_key(ip))
            self._store.delete(self._lock_key(ip))
            return
        if _login_failed(response):
            failures = self._store.incr(self._fail_key(ip), self._lockout)
            if failures >= self._max_attempts:
                backoff = self._lockout * (2 ** max(0, failures - self._max_attempts))
                self._store.set(self._lock_key(ip), 1, ttl=int(backoff))

    def _is_login(self, request: HttpRequest) -> bool:
        return any(request.path.startswith(p) for p in self._login_paths)

    def _fail_key(self, ip: str) -> str:
        return f"{self._key_prefix}:fail:{ip}"

    def _lock_key(self, ip: str) -> str:
        return f"{self._key_prefix}:lock:{ip}"

    @classmethod
    def from_config(cls, config: Any, store: Store) -> BruteForceProtector:
        bf = config.get("BRUTE_FORCE") or {}
        return cls(
            store=store,
            max_attempts=int(bf.get("max_attempts", 5)),
            lockout_seconds=int(bf.get("lockout_seconds", 900)),
            login_paths=list(bf.get("login_paths") or []),
            enabled=bool(bf.get("enabled", True)),
            trusted_proxies=list(config.get("TRUSTED_PROXIES") or []),
        )


def _login_succeeded(response: HttpResponse) -> bool:
    # Successful Django logins redirect away from the login form.
    return 300 <= response.status_code < 400


def _login_failed(response: HttpResponse) -> bool:
    return response.status_code in (200, 401, 403)
