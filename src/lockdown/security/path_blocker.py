from __future__ import annotations

from typing import Any

from django.http import HttpRequest, HttpResponse, HttpResponseNotFound


class SensitivePathBlocker:
    """Returns 404 for paths commonly probed by scanners."""

    def __init__(self, paths: list[str], enabled: bool = True) -> None:
        self._paths = tuple(p.rstrip("/") or "/" for p in (paths or []))
        self._enabled = enabled and bool(self._paths)

    @property
    def enabled(self) -> bool:
        return self._enabled

    def check(self, request: HttpRequest) -> HttpResponse | None:
        if not self._enabled:
            return None
        path = request.path.rstrip("/") or "/"
        for blocked in self._paths:
            if path == blocked or path.startswith(blocked + "/"):
                return HttpResponseNotFound()
        return None

    @classmethod
    def from_config(cls, config: Any) -> SensitivePathBlocker:
        return cls(
            paths=list(config.get("SENSITIVE_PATHS") or []),
            enabled=bool(config.get("BLOCK_SENSITIVE_PATHS")),
        )
