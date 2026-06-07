from __future__ import annotations

import django
import pytest
from django.conf import settings as django_settings
from django.core.cache import caches
from django.test import Client


def pytest_configure() -> None:
    if not django_settings.configured:  # pragma: no cover - safety net
        django.setup()


@pytest.fixture(autouse=True)
def _clear_cache() -> None:
    caches["default"].clear()


@pytest.fixture(autouse=True)
def _reset_lockdown(settings) -> None:
    settings.LOCKDOWN = {}


@pytest.fixture
def client() -> Client:
    return Client()
