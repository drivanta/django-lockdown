from __future__ import annotations

from django.apps import AppConfig


class LockdownConfig(AppConfig):
    name = "lockdown"
    label = "lockdown"
    verbose_name = "Django Lockdown"
