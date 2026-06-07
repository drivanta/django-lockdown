from __future__ import annotations

from collections.abc import Iterable
from typing import Any

_DIRECTIVE_ORDER = (
    "default_src",
    "script_src",
    "style_src",
    "img_src",
    "font_src",
    "connect_src",
    "media_src",
    "frame_src",
    "child_src",
    "worker_src",
    "manifest_src",
    "object_src",
    "base_uri",
    "form_action",
    "frame_ancestors",
    "report_uri",
)


class ContentSecurityPolicy:
    """Builds a Content-Security-Policy header value from a directive map."""

    def __init__(self, directives: dict[str, Iterable[str]], report_only: bool = False) -> None:
        self._directives = {k: list(v) for k, v in directives.items() if v}
        self._report_only = report_only

    @property
    def header_name(self) -> str:
        return (
            "Content-Security-Policy-Report-Only"
            if self._report_only
            else "Content-Security-Policy"
        )

    def header_value(self) -> str:
        ordered: list[tuple[str, list[str]]] = []
        seen: set[str] = set()
        for key in _DIRECTIVE_ORDER:
            if key in self._directives:
                ordered.append((key, self._directives[key]))
                seen.add(key)
        for key, values in self._directives.items():
            if key not in seen:
                ordered.append((key, values))
        return "; ".join(f"{_to_directive(k)} {' '.join(v)}" for k, v in ordered)

    @classmethod
    def from_config(cls, config: Any) -> ContentSecurityPolicy | None:
        directives = config.get("CSP") or {}
        if not directives:
            return None
        return cls(directives, report_only=bool(config.get("CSP_REPORT_ONLY")))


def _to_directive(name: str) -> str:
    return name.replace("_", "-")
