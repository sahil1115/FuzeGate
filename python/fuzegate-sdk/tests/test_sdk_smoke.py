"""Phase 1 smoke tests for the SDK placeholder: importable, inert and without privileged surface."""

import importlib
import socket
from typing import NoReturn

import pytest


def test_imports_and_reports_version() -> None:
    import fuzegate_sdk

    assert fuzegate_sdk.__version__ == "0.1.0.dev0"


def test_import_performs_no_network_access(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> NoReturn:
        raise AssertionError("SDK import must not open network connections")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    import fuzegate_sdk

    importlib.reload(fuzegate_sdk)


def test_exposes_no_public_surface_yet() -> None:
    import fuzegate_sdk

    assert fuzegate_sdk.__all__ == ["__version__"]
