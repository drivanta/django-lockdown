from __future__ import annotations

from typing import Any

from django.core.cache import caches


class CacheStore:
    """Store backed by a named Django cache alias."""

    def __init__(self, alias: str = "default") -> None:
        self._alias = alias

    @property
    def _cache(self) -> Any:
        return caches[self._alias]

    def get(self, key: str, default: Any = None) -> Any:
        return self._cache.get(key, default)

    def set(self, key: str, value: Any, ttl: int) -> None:
        self._cache.set(key, value, timeout=ttl)

    def incr(self, key: str, ttl: int) -> int:
        # `add` is atomic on cache backends that support it. The TTL is fixed
        # at first write so each window resets cleanly without a sliding TTL.
        cache = self._cache
        if cache.add(key, 1, timeout=ttl):
            return 1
        try:
            return int(cache.incr(key))
        except ValueError:
            cache.set(key, 1, timeout=ttl)
            return 1

    def delete(self, key: str) -> None:
        self._cache.delete(key)
