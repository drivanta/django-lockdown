from __future__ import annotations

from lockdown.conf import Settings
from lockdown.security.csp import ContentSecurityPolicy


def test_csp_header_orders_directives() -> None:
    csp = ContentSecurityPolicy(
        {
            "img_src": ["'self'", "data:"],
            "default_src": ["'self'"],
            "script_src": ["'self'"],
        }
    )
    value = csp.header_value()
    assert value.startswith("default-src 'self'")
    assert "script-src 'self'" in value
    assert "img-src 'self' data:" in value


def test_csp_report_only_header_name() -> None:
    csp = ContentSecurityPolicy({"default_src": ["'self'"]}, report_only=True)
    assert csp.header_name == "Content-Security-Policy-Report-Only"


def test_csp_from_config_uses_defaults() -> None:
    csp = ContentSecurityPolicy.from_config(Settings())
    assert csp is not None
    assert "default-src 'self'" in csp.header_value()


def test_csp_from_config_returns_none_when_disabled() -> None:
    csp = ContentSecurityPolicy.from_config(Settings({"CSP": None}))
    assert csp is None
