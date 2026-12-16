from enum import Enum
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from drakrun.lib import drakvuf_compat, feature_flags
from drakrun.lib.config import DrakrunConfigSection
from drakrun.lib.feature_flags import (
    ExperimentalFeatureFlag,
    FeatureFlagType,
    StandardFeatureFlag,
    evaluate_feature_flags,
    parse_feature_flag_overrides,
    validate_flags,
)
from drakrun.lib.version_detection import DrakvufVersionInfo

COMMIT = "640e266d469add4ccf9fbfbd5176a3f169dd7d5e"


class Flags(Enum):
    FLAG_STD = "flag_std"
    FLAG_EXP = "flag_exp"


REGISTRY = [
    StandardFeatureFlag(Flags.FLAG_STD, min_height=1600, min_commit=COMMIT),
    ExperimentalFeatureFlag(Flags.FLAG_EXP),
]


@pytest.fixture
def registry(monkeypatch):
    monkeypatch.setattr(drakvuf_compat, "FeatureFlags", Flags)
    monkeypatch.setattr(drakvuf_compat, "FLAGS", REGISTRY)
    monkeypatch.setattr(feature_flags, "_active", None)


def test_registered_flags_are_valid():
    validate_flags(drakvuf_compat.FLAGS, drakvuf_compat.FeatureFlags)


def test_flag_types():
    assert REGISTRY[0].type == FeatureFlagType.STANDARD
    assert REGISTRY[1].type == FeatureFlagType.EXPERIMENTAL


@pytest.mark.parametrize(
    "min_height, min_commit",
    [
        (0, COMMIT),
        (True, COMMIT),
        ("1600", COMMIT),
        (1600, COMMIT[:12]),
        (1600, COMMIT.upper()),
    ],
)
def test_standard_flag_needs_height_and_full_commit(min_height, min_commit):
    with pytest.raises(ValueError):
        StandardFeatureFlag(
            Flags.FLAG_STD, min_height=min_height, min_commit=min_commit
        )


def test_standard_flag_needs_both_values():
    with pytest.raises(TypeError):
        StandardFeatureFlag(Flags.FLAG_STD, min_height=1600)


def test_experimental_flag_takes_no_height_or_commit():
    with pytest.raises(TypeError):
        ExperimentalFeatureFlag(Flags.FLAG_EXP, min_height=1600)
    with pytest.raises(TypeError):
        ExperimentalFeatureFlag(Flags.FLAG_EXP, min_commit=COMMIT)


def test_validate_flags():
    validate_flags(REGISTRY, Flags)
    with pytest.raises(ValueError, match="not registered: flag_exp"):
        validate_flags(REGISTRY[:1], Flags)
    with pytest.raises(ValueError, match="more than once"):
        validate_flags(REGISTRY + [ExperimentalFeatureFlag(Flags.FLAG_EXP)], Flags)


def test_parse_overrides():
    assert parse_feature_flag_overrides("", Flags) == {}
    assert parse_feature_flag_overrides(" -flag_std\t+flag_exp ", Flags) == {
        Flags.FLAG_STD: False,
        Flags.FLAG_EXP: True,
    }


@pytest.mark.parametrize(
    "value, message",
    [
        ("flag_std", "must be"),
        ("+-flag_std", "must be"),
        ("+ flag_std", "must be"),
        ("+flag_nope", "Unknown feature flag 'flag_nope'"),
        ("+flag_std -flag_std", "more than once"),
    ],
)
def test_parse_invalid_overrides(value, message):
    with pytest.raises(ValueError, match=message):
        parse_feature_flag_overrides(value, Flags)


def _active(main_height, overrides=""):
    states = evaluate_feature_flags(
        main_height, parse_feature_flag_overrides(overrides, Flags), REGISTRY
    )
    return feature_flags.active_flags(states)


def test_standard_flag_follows_main_height():
    assert _active(1599) == frozenset()
    assert _active(1600) == {Flags.FLAG_STD}
    assert _active(1700) == {Flags.FLAG_STD}


def test_overrides_take_precedence():
    assert _active(1700, "-flag_std") == frozenset()
    assert _active(1500, "+flag_std") == {Flags.FLAG_STD}
    assert _active(1500, "+flag_exp") == {Flags.FLAG_EXP}
    assert _active(1700, "-flag_std +flag_exp") == {Flags.FLAG_EXP}


def test_state_reasons():
    states = evaluate_feature_flags(1500, {Flags.FLAG_EXP: True}, REGISTRY)
    assert [state.reason for state in states] == [
        "engine main height 1500 < 1600",
        "forced on in config",
    ]


def _config(main_height_override=None, overrides=None):
    return SimpleNamespace(
        drakrun=SimpleNamespace(
            override_drakvuf_main_height=main_height_override,
            override_feature_flags=overrides,
        )
    )


def _version(main_height):
    return DrakvufVersionInfo(
        project_version="1.1", main_height=main_height, commit="abc", debug_build=False
    )


def test_is_active(registry):
    feature_flags.init_feature_flags(_config(overrides="+flag_exp"), _version(1600))
    assert feature_flags.is_active(Flags.FLAG_STD)
    assert feature_flags.is_active(Flags.FLAG_EXP)
    feature_flags.init_feature_flags(_config(overrides="-flag_std"), _version(1600))
    assert not feature_flags.is_active(Flags.FLAG_STD)
    assert not feature_flags.is_active(Flags.FLAG_EXP)


def test_is_active_initializes_on_first_call(registry, monkeypatch):
    from drakrun.lib import config, version_detection

    overrides = []
    monkeypatch.setattr(config, "load_config", lambda: _config(1650))

    def get_drakvuf_version(main_height_override=None):
        overrides.append(main_height_override)
        return _version(main_height_override)

    monkeypatch.setattr(version_detection, "get_drakvuf_version", get_drakvuf_version)
    assert feature_flags.is_active(Flags.FLAG_STD)
    assert not feature_flags.is_active(Flags.FLAG_EXP)
    # Computed once, with the main height override from the config
    assert overrides == [1650]


def test_is_active_takes_only_flags(registry):
    with pytest.raises(TypeError):
        feature_flags.is_active("flag_std")


def test_config_section_checks_overrides():
    base = dict(plugins=[], default_timeout=60)
    section = DrakrunConfigSection(**base)
    assert section.override_drakvuf_main_height is None
    assert section.override_feature_flags is None
    assert (
        DrakrunConfigSection(
            **base, override_drakvuf_main_height=1509, override_feature_flags=""
        ).override_drakvuf_main_height
        == 1509
    )
    with pytest.raises(ValidationError):
        DrakrunConfigSection(**base, override_drakvuf_main_height=0)
    with pytest.raises(ValidationError, match="Unknown feature flag"):
        DrakrunConfigSection(**base, override_feature_flags="+flag_nope")
