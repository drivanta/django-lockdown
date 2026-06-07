from __future__ import annotations

from django.test import RequestFactory

from lockdown.security.ip_allowlist import AdminAllowlist, client_ip


def _request(path: str, remote: str = "1.2.3.4", **meta):
    return RequestFactory().get(path, REMOTE_ADDR=remote, **meta)


def test_allowlist_disabled_when_empty() -> None:
    allowlist = AdminAllowlist(allowed=[])
    assert allowlist.enabled is False
    assert allowlist.check(_request("/admin/")) is None


def test_allowlist_permits_listed_ip() -> None:
    allowlist = AdminAllowlist(allowed=["1.2.3.4"])
    assert allowlist.check(_request("/admin/")) is None


def test_allowlist_blocks_other_ip() -> None:
    allowlist = AdminAllowlist(allowed=["1.2.3.4"])
    response = allowlist.check(_request("/admin/", remote="9.9.9.9"))
    assert response is not None
    assert response.status_code == 403


def test_allowlist_ignores_non_admin_paths() -> None:
    allowlist = AdminAllowlist(allowed=["1.2.3.4"])
    assert allowlist.check(_request("/", remote="9.9.9.9")) is None


def test_allowlist_accepts_cidr() -> None:
    allowlist = AdminAllowlist(allowed=["10.0.0.0/8"])
    assert allowlist.check(_request("/admin/", remote="10.42.7.1")) is None
    assert allowlist.check(_request("/admin/", remote="11.0.0.1")) is not None


def test_client_ip_uses_forwarded_when_proxy_trusted() -> None:
    request = _request("/", remote="127.0.0.1", HTTP_X_FORWARDED_FOR="5.5.5.5, 127.0.0.1")
    assert client_ip(request, trusted_proxies=["127.0.0.1"]) == "5.5.5.5"


def test_client_ip_ignores_forwarded_when_proxy_untrusted() -> None:
    request = _request("/", remote="8.8.8.8", HTTP_X_FORWARDED_FOR="5.5.5.5")
    assert client_ip(request, trusted_proxies=["127.0.0.1"]) == "8.8.8.8"
