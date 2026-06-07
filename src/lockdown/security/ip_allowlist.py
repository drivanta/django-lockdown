from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Any

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden


def client_ip(request: HttpRequest, trusted_proxies: list[str] | None = None) -> str:
    """Return the request's client IP, respecting X-Forwarded-For when trusted."""
    remote = request.META.get("REMOTE_ADDR", "")
    if not trusted_proxies:
        return remote
    if not _ip_in_networks(remote, trusted_proxies):
        return remote
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if not forwarded:
        return remote
    candidate = forwarded.split(",")[0].strip()
    return candidate or remote


def _ip_in_networks(candidate: str, networks: list[str]) -> bool:
    if not candidate:
        return False
    try:
        addr = ip_address(candidate)
    except ValueError:
        return False
    for entry in networks:
        try:
            if addr in ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


class AdminAllowlist:
    """Restricts a URL prefix to a list of IP addresses or CIDR networks."""

    def __init__(
        self,
        allowed: list[str],
        url_prefix: str = "/admin/",
        trusted_proxies: list[str] | None = None,
    ) -> None:
        self._allowed = list(allowed or [])
        self._url_prefix = url_prefix
        self._trusted_proxies = list(trusted_proxies or [])

    @property
    def enabled(self) -> bool:
        return bool(self._allowed)

    def check(self, request: HttpRequest) -> HttpResponse | None:
        if not self.enabled:
            return None
        if not request.path.startswith(self._url_prefix):
            return None
        ip = client_ip(request, self._trusted_proxies)
        if _ip_in_networks(ip, self._allowed):
            return None
        return HttpResponseForbidden("Access denied.")

    @classmethod
    def from_config(cls, config: Any) -> AdminAllowlist:
        return cls(
            allowed=list(config.get("ADMIN_ALLOWLIST") or []),
            url_prefix=str(config.get("ADMIN_URL_PREFIX") or "/admin/"),
            trusted_proxies=list(config.get("TRUSTED_PROXIES") or []),
        )
