from __future__ import annotations

from django.test import RequestFactory

from lockdown.security.rate_limit import RateLimiter
from lockdown.storage.cache_store import CacheStore


def _request(path: str = "/", remote: str = "1.2.3.4"):
    return RequestFactory().get(path, REMOTE_ADDR=remote)


def test_under_limit_passes() -> None:
    limiter = RateLimiter(CacheStore(), requests=3, window=60)
    for _ in range(3):
        assert limiter.check(_request()) is None


def test_over_limit_returns_429() -> None:
    limiter = RateLimiter(CacheStore(), requests=2, window=60)
    assert limiter.check(_request()) is None
    assert limiter.check(_request()) is None
    response = limiter.check(_request())
    assert response is not None
    assert response.status_code == 429
    assert response["Retry-After"] == "60"


def test_separate_ips_have_separate_buckets() -> None:
    limiter = RateLimiter(CacheStore(), requests=1, window=60)
    assert limiter.check(_request(remote="1.1.1.1")) is None
    assert limiter.check(_request(remote="2.2.2.2")) is None
    assert limiter.check(_request(remote="1.1.1.1")) is not None


def test_disabled_passes_unconditionally() -> None:
    limiter = RateLimiter(CacheStore(), requests=1, window=60, enabled=False)
    for _ in range(10):
        assert limiter.check(_request()) is None


def test_exempt_paths_skip_limiter() -> None:
    limiter = RateLimiter(
        CacheStore(), requests=1, window=60, exempt_paths=["/health"]
    )
    assert limiter.check(_request("/health")) is None
    assert limiter.check(_request("/health")) is None
