"""Phase 1 smoke tests for the bypass-harness placeholder."""

import importlib
import socket
from typing import NoReturn

import pytest


def test_imports_and_reports_version() -> None:
    import fuzegate_harness

    assert fuzegate_harness.__version__ == "0.1.0.dev0"


def test_import_performs_no_network_access(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> NoReturn:
        raise AssertionError("harness import must not open network connections")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    import fuzegate_harness

    importlib.reload(fuzegate_harness)
