import logging

import pytest
from click.testing import CliRunner

from drakrun.cli import version as version_cli
from drakrun.lib.drakvuf_compat import MINIMUM_DRAKVUF_MAIN_HEIGHT
from drakrun.lib.version_detection import (
    DrakvufNotFound,
    DrakvufVersionInfo,
    UnsupportedDrakvufVersion,
)


@pytest.fixture
def xen(monkeypatch):
    monkeypatch.setattr(version_cli, "get_xen_version", lambda: (4, 19))
    monkeypatch.setattr(version_cli, "warn_about_xl_cfg_template", lambda: False)


def test_supported_drakvuf(xen, monkeypatch, caplog):
    version_info = DrakvufVersionInfo(
        project_version="1.1",
        main_height=MINIMUM_DRAKVUF_MAIN_HEIGHT,
        commit="640e266",
        debug_build=False,
    )
    monkeypatch.setattr(version_cli, "get_drakvuf_version", lambda: version_info)
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(version_cli.version)
    assert result.exit_code == 0
    assert f"DRAKVUF version: 1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT}-640e266" in caplog.text
    assert "Xen version: 4.19" in caplog.text
    assert "not supported" not in caplog.text


def test_unsupported_drakvuf(xen, monkeypatch, caplog):
    def get_drakvuf_version():
        raise UnsupportedDrakvufVersion("DRAKVUF engine is too old: main height is 1")

    monkeypatch.setattr(version_cli, "get_drakvuf_version", get_drakvuf_version)
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(version_cli.version)
    # Reported as a warning, the other versions are still printed
    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert (
        "Installed DRAKVUF engine is not supported: "
        "DRAKVUF engine is too old: main height is 1" in caplog.text
    )
    assert "DRAKVUF Sandbox version:" in caplog.text
    assert "Xen version: 4.19" in caplog.text


def test_drakvuf_not_found(xen, monkeypatch, caplog):
    def get_drakvuf_version():
        raise DrakvufNotFound("Failed to execute 'drakvuf -h' command.")

    monkeypatch.setattr(version_cli, "get_drakvuf_version", get_drakvuf_version)
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(version_cli.version)
    # Reported as a warning, the other versions are still printed
    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "DRAKVUF engine binary ('drakvuf') was not found" in caplog.text
    assert "DRAKVUF Sandbox version:" in caplog.text
    assert "Xen version: 4.19" in caplog.text
