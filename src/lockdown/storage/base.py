from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class Store(Protocol):
    """Minimal key-value backend used by stateful security modules."""

    def get(self, key: str, default: Any = None) -> Any: ...

    def set(self, key: str, value: Any, ttl: int) -> None: ...

    def incr(self, key: str, ttl: int) -> int: ...

    def delete(self, key: str) -> None: ...
