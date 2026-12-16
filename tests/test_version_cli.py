import logging
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from drakrun.cli import version as version_cli
from drakrun.lib.drakvuf_compat import MINIMUM_DRAKVUF_MAIN_HEIGHT
from drakrun.lib.version_detection import (
    DrakvufNotFound,
    DrakvufVersionInfo,
    UnsupportedDrakvufVersion,
)


def _config(main_height_override=None, overrides=None):
    return SimpleNamespace(
        drakrun=SimpleNamespace(
            override_drakvuf_main_height=main_height_override,
            override_feature_flags=overrides,
        )
    )


@pytest.fixture
def xen(monkeypatch):
    monkeypatch.setattr(version_cli, "get_xen_version", lambda: (4, 19))
    monkeypatch.setattr(version_cli, "warn_about_xl_cfg_template", lambda: False)
    monkeypatch.setattr(version_cli, "load_config", _config)


def test_supported_drakvuf(xen, monkeypatch, caplog):
    version_info = DrakvufVersionInfo(
        project_version="1.1",
        main_height=MINIMUM_DRAKVUF_MAIN_HEIGHT,
        commit="640e266",
        debug_build=False,
    )
    monkeypatch.setattr(
        version_cli, "get_drakvuf_version", lambda main_height_override: version_info
    )
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(version_cli.version)
    assert result.exit_code == 0
    assert f"DRAKVUF version: 1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT}-640e266" in caplog.text
    assert "Xen version: 4.19" in caplog.text
    assert "not supported" not in caplog.text


def test_unsupported_drakvuf(xen, monkeypatch, caplog):
    def get_drakvuf_version(main_height_override):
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
    def get_drakvuf_version(main_height_override):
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


def test_main_height_override(xen, monkeypatch, caplog):
    def load_config():
        return _config(main_height_override=MINIMUM_DRAKVUF_MAIN_HEIGHT)

    def get_drakvuf_version(main_height_override):
        assert main_height_override == MINIMUM_DRAKVUF_MAIN_HEIGHT
        return DrakvufVersionInfo(
            project_version="1.1",
            main_height=main_height_override,
            commit="640e266",
            debug_build=False,
            detected_main_height=None,
            main_height_overridden=True,
        )

    monkeypatch.setattr(version_cli, "load_config", load_config)
    monkeypatch.setattr(version_cli, "get_drakvuf_version", get_drakvuf_version)
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(version_cli.version)
    assert result.exit_code == 0
    assert "DRAKVUF version: 1.1-unknown-640e266" in caplog.text
    assert (
        f"Main height: {MINIMUM_DRAKVUF_MAIN_HEIGHT} (override_drakvuf_main_height"
        in caplog.text
    )


def test_invalid_config(xen, monkeypatch, caplog):
    def load_config():
        raise ValueError("bad config")

    overrides = []

    def get_drakvuf_version(main_height_override):
        overrides.append(main_height_override)
        raise DrakvufNotFound("Failed to execute 'drakvuf -h' command.")

    monkeypatch.setattr(version_cli, "load_config", load_config)
    monkeypatch.setattr(version_cli, "get_drakvuf_version", get_drakvuf_version)
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(version_cli.version)
    assert result.exit_code == 1
    assert (
        "Configuration not loaded, its overrides are not applied: bad config"
        in caplog.text
    )
    assert overrides == [None]
    assert "Xen version: 4.19" in caplog.text


def test_feature_flags_listed(xen, monkeypatch, caplog):
    from enum import Enum

    from drakrun.lib import drakvuf_compat, feature_flags

    class Flags(Enum):
        FLAG_STD = "flag_std"
        FLAG_EXP = "flag_exp"

    monkeypatch.setattr(drakvuf_compat, "FeatureFlags", Flags)
    monkeypatch.setattr(
        drakvuf_compat,
        "FLAGS",
        [
            feature_flags.StandardFeatureFlag(
                Flags.FLAG_STD,
                min_height=MINIMUM_DRAKVUF_MAIN_HEIGHT + 1,
                min_commit="0" * 40,
            ),
            feature_flags.ExperimentalFeatureFlag(Flags.FLAG_EXP),
        ],
    )
    monkeypatch.setattr(
        version_cli, "load_config", lambda: _config(overrides="+flag_exp")
    )
    version_info = DrakvufVersionInfo(
        project_version="1.1",
        main_height=MINIMUM_DRAKVUF_MAIN_HEIGHT,
        commit="640e266",
        debug_build=False,
    )
    monkeypatch.setattr(
        version_cli, "get_drakvuf_version", lambda main_height_override: version_info
    )
    with caplog.at_level(logging.INFO):
        result = CliRunner().invoke(version_cli.version)
    assert result.exit_code == 0
    assert (
        "Feature flag flag_std (standard): inactive, engine main height "
        f"{MINIMUM_DRAKVUF_MAIN_HEIGHT} < {MINIMUM_DRAKVUF_MAIN_HEIGHT + 1}"
    ) in caplog.text
    assert (
        "Feature flag flag_exp (experimental): active, forced on in config"
        in caplog.text
    )
