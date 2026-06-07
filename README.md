# django-lockdown

Django security middleware bundle. Production-grade defaults in one install.

[![License: MIT](https://img.shields.io/badge/License-MIT-0A1628.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-0A1628.svg)](https://www.python.org)
[![Django](https://img.shields.io/badge/django-4.2+-00D4AA.svg)](https://www.djangoproject.com)
[![CI](https://img.shields.io/badge/CI-pending-00D4AA.svg)](https://github.com/drivanta/django-lockdown/actions)
[![Drivanta Labs](https://img.shields.io/badge/Drivanta-Labs-00D4AA.svg)](https://drivanta.co)

A single middleware that bundles the security defaults most Django apps reach
for on day one: secure cookies, HSTS, SSL redirect, a strong Content Security
Policy, per-IP rate limiting, admin IP allowlisting, brute-force login
throttling, and a sensitive-paths blocker for noisy scanners.

## What it does

- Secure cookie flags: HttpOnly, Secure, SameSite
- HSTS with includeSubDomains and preload defaults
- SSL redirect (configurable)
- Strong Content Security Policy headers
- X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Per-IP request rate limiting via Django cache
- Admin URL IP allowlist
- Brute-force login throttling with exponential backoff
- Sensitive-path blocker for known scanner endpoints (`/.env`, `/wp-admin`, ...)

## Install

```bash
pip install django-lockdown
```

For local development:

```bash
pip install -e ".[dev]"
```

## Quick start

In `settings.py`:

```python
INSTALLED_APPS = [
    # ...
    "lockdown",
]

MIDDLEWARE = [
    "lockdown.middleware.LockdownMiddleware",
    # ... your other middleware
]

from lockdown import apply_secure_defaults
apply_secure_defaults(globals())
```

That single call sets sensible production defaults for cookies, HSTS, SSL
redirect, referrer policy, and a baseline LOCKDOWN config.

## Configuration

Override anything via the `LOCKDOWN` setting:

```python
LOCKDOWN = {
    "RATE_LIMIT": {"requests": 100, "window": 60},
    "ADMIN_ALLOWLIST": ["1.2.3.4", "10.0.0.0/8"],
    "BRUTE_FORCE": {"max_attempts": 5, "lockout_seconds": 900},
    "CSP": {
        "default_src": ["'self'"],
        "script_src": ["'self'"],
        "style_src": ["'self'", "'unsafe-inline'"],
        "img_src": ["'self'", "data:"],
    },
    "BLOCK_SENSITIVE_PATHS": True,
    "SENSITIVE_PATHS": ["/.env", "/wp-admin", "/.git"],
    "HSTS_SECONDS": 31536000,
    "FRAME_OPTIONS": "DENY",
    "REFERRER_POLICY": "strict-origin-when-cross-origin",
    "ADMIN_URL_PREFIX": "/admin/",
    "CACHE_ALIAS": "default",
    "TRUSTED_PROXIES": [],
}
```

Each key is optional. Anything you omit falls back to the built-in default.

## What's included

| Protection            | Default                          | Configurable |
| --------------------- | -------------------------------- | ------------ |
| Secure cookies        | HttpOnly + Secure + SameSite=Lax | yes          |
| HSTS                  | 1 year, includeSubDomains        | yes          |
| SSL redirect          | on                               | yes          |
| CSP                   | strict self-only baseline        | yes          |
| X-Frame-Options       | DENY                             | yes          |
| X-Content-Type-Options| nosniff                          | no           |
| Referrer-Policy       | strict-origin-when-cross-origin  | yes          |
| Rate limit            | 120 req / 60 s per IP            | yes          |
| Admin allowlist       | empty (disabled)                 | yes          |
| Brute force           | 5 attempts / 15 min lockout      | yes          |
| Sensitive paths       | common scanner endpoints         | yes          |

## Requirements

- Python 3.11+
- Django 4.2+ (4.2 LTS and 5.x tested)

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests
```

## License

MIT. See [LICENSE](LICENSE).

---

Built by [Drivanta Labs](https://drivanta.co) · [github.com/drivanta](https://github.com/drivanta)

Copyright (c) 2026 Drivanta.
