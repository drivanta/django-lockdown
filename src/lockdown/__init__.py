from __future__ import annotations

from lockdown.defaults import apply_secure_defaults
from lockdown.middleware import LockdownMiddleware

__version__ = "0.1.0"

default_app_config = "lockdown.apps.LockdownConfig"

__all__ = ["LockdownMiddleware", "__version__", "apply_secure_defaults"]
