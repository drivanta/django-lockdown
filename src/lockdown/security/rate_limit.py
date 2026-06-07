from __future__ import annotations

from typing import Any

from django.http import HttpRequest, HttpResponse

from lockdown.security.ip_allowlist import client_ip
from lockdown.storage.base import Store


class RateLimitExceeded(HttpResponse):
    status_code = 429

    def __init__(self, retry_after: int) -> None:
        super().__init__("Too Many Requests", content_type="text/plain")
        self["Retry-After"] = str(retry_after)


class RateLimiter:
    """Fixed-window per-IP rate limiter backed by a Store."""

    def __init__(
        self,
        store: Store,
        requests: int,
        window: int,
        enabled: bool = True,
        trusted_proxies: list[str] | None = None,
        exempt_paths: list[str] | None = None,
        key_prefix: str = "lockdown:rl",
    ) -> None:
        self._store = store
        self._requests = max(1, int(requests))
        self._window = max(1, int(window))
        self._enabled = enabled
        self._trusted_proxies = list(trusted_proxies or [])
        self._exempt_paths = tuple(exempt_paths or [])
        self._key_prefix = key_prefix

    @property
    def enabled(self) -> bool:
        return self._enabled

    def check(self, request: HttpRequest) -> HttpResponse | None:
        if not self._enabled:
            return None
        if self._is_exempt(request.path):
            return None
        ip = client_ip(request, self._trusted_proxies) or "unknown"
        key = f"{self._key_prefix}:{ip}"
        count = self._store.incr(key, self._window)
        if count > self._requests:
            return RateLimitExceeded(retry_after=self._window)
        return None

    def _is_exempt(self, path: str) -> bool:
        return any(path.startswith(p) for p in self._exempt_paths)

    @classmethod
    def from_config(cls, config: Any, store: Store) -> RateLimiter:
        rate = config.get("RATE_LIMIT") or {}
        return cls(
            store=store,
            requests=int(rate.get("requests", 120)),
            window=int(rate.get("window", 60)),
            enabled=bool(rate.get("enabled", True)),
            trusted_proxies=list(config.get("TRUSTED_PROXIES") or []),
            exempt_paths=list(config.get("EXEMPT_PATHS") or []),
        )
