"""
Feature flags: parts of DRAKVUF Sandbox that need a newer DRAKVUF engine than
the minimum supported one (standard flags) or that are not ready to be on by
default (experimental flags).

Other parts of DRAKVUF Sandbox ask about a flag with
``is_active(FeatureFlags.FLAG_...)``. The answer comes from the effective set
of active flags:

- a standard flag is active when the main height of the DRAKVUF engine is at
  least its ``min_height``;
- an experimental flag is never active by itself;
- ``override_feature_flags`` in the ``[drakrun]`` section of config.toml
  forces flags on (``+flag``) or off (``-flag``), e.g.
  ``"-flag_supports_clr64_profile +flag_supports_shellexec_verb"``;
- ``override_drakvuf_main_height`` in the same section replaces the main
  height that the engine reports (see version_detection.py).

This module is the engine: FeatureFlags and FLAGS, the flags themselves, are
defined in drakvuf_compat.py. It uses only the standard library at import time,
so that CI can read drakvuf_compat.py without installing DRAKVUF Sandbox
(scripts/drakvuf_main_height.py).
"""

import dataclasses
import logging
import re
from enum import Enum
from typing import Dict, FrozenSet, List, Mapping, Optional, Sequence, Type, Union

log = logging.getLogger(__name__)


class FeatureFlagType(Enum):
    STANDARD = "standard"
    EXPERIMENTAL = "experimental"


@dataclasses.dataclass(frozen=True)
class StandardFeatureFlag:
    """
    Active when the DRAKVUF engine's main height is at least min_height.

    min_commit is the commit that brought the feature to DRAKVUF main (usually
    the merge commit of its pull request) and min_height its main height: a pair
    as described in drakvuf_compat.py.
    """

    flag: Enum
    min_height: int
    min_commit: str

    type = FeatureFlagType.STANDARD

    def __post_init__(self):
        _check_flag_member(self.flag)
        if (
            not isinstance(self.min_height, int)
            or isinstance(self.min_height, bool)
            or self.min_height < 1
        ):
            raise ValueError(
                f"{self.flag.value}: min_height must be a positive integer, "
                f"got {self.min_height!r}"
            )
        if not isinstance(self.min_commit, str) or not re.fullmatch(
            r"[0-9a-f]{40}", self.min_commit
        ):
            raise ValueError(
                f"{self.flag.value}: min_commit must be a full lowercase commit hash, "
                f"got {self.min_commit!r}"
            )


@dataclasses.dataclass(frozen=True)
class ExperimentalFeatureFlag:
    """Active only when forced on with override_feature_flags."""

    flag: Enum

    type = FeatureFlagType.EXPERIMENTAL

    def __post_init__(self):
        _check_flag_member(self.flag)


FeatureFlag = Union[StandardFeatureFlag, ExperimentalFeatureFlag]


def _check_flag_member(flag) -> None:
    if not isinstance(flag, Enum):
        raise TypeError(f"Feature flag must be a FeatureFlags member, got {flag!r}")


def _compat():
    # Imported on use: drakvuf_compat imports the definitions from this module
    from . import drakvuf_compat

    return drakvuf_compat


def validate_flags(flags: Sequence[FeatureFlag], flag_enum: Type[Enum]) -> None:
    """Checks that every member of flag_enum is registered exactly once."""
    registered = set()
    for feature_flag in flags:
        if not isinstance(feature_flag, (StandardFeatureFlag, ExperimentalFeatureFlag)):
            raise TypeError(f"Not a feature flag definition: {feature_flag!r}")
        if not isinstance(feature_flag.flag, flag_enum):
            raise TypeError(
                f"Feature flag {feature_flag.flag!r} is not a {flag_enum.__name__} member"
            )
        if feature_flag.flag in registered:
            raise ValueError(
                f"Feature flag {feature_flag.flag.value} is registered more than once"
            )
        registered.add(feature_flag.flag)
    missing = [flag.value for flag in flag_enum if flag not in registered]
    if missing:
        raise ValueError(f"Feature flags not registered: {', '.join(missing)}")


_OVERRIDE_TOKEN_RE = re.compile(r"([+-])(\w+)", re.ASCII)


def parse_feature_flag_overrides(
    value: str, flag_enum: Optional[Type[Enum]] = None
) -> Dict[Enum, bool]:
    """
    Parses override_feature_flags: whitespace-separated "+flag" (force on)
    and "-flag" (force off). Returns {flag: forced state}. flag_enum defaults
    to drakvuf_compat.FeatureFlags.
    """
    if flag_enum is None:
        flag_enum = _compat().FeatureFlags
    overrides: Dict[Enum, bool] = {}
    for token in value.split():
        match = _OVERRIDE_TOKEN_RE.fullmatch(token)
        if not match:
            raise ValueError(
                f"Feature flag override must be +<flag> or -<flag>, got {token!r}"
            )
        sign, name = match.groups()
        # Not flag_enum(name): calling an enum without members creates a new enum
        flag = {member.value: member for member in flag_enum}.get(name)
        if flag is None:
            known = ", ".join(member.value for member in flag_enum) or "none"
            raise ValueError(
                f"Unknown feature flag {name!r} in override (known flags: {known})"
            )
        if flag in overrides:
            raise ValueError(f"Feature flag {name!r} is overridden more than once")
        overrides[flag] = sign == "+"
    return overrides


@dataclasses.dataclass(frozen=True)
class FeatureFlagState:
    definition: FeatureFlag
    active: bool
    # Why the flag is (in)active, for logs and 'drakrun version'
    reason: str

    @property
    def flag(self) -> Enum:
        return self.definition.flag


def evaluate_feature_flags(
    main_height: int,
    overrides: Mapping[Enum, bool],
    flags: Optional[Sequence[FeatureFlag]] = None,
) -> List[FeatureFlagState]:
    """
    Effective state of every flag for an engine of this main height. flags
    defaults to drakvuf_compat.FLAGS.
    """
    if flags is None:
        flags = _compat().FLAGS
    known = {feature_flag.flag for feature_flag in flags}
    unknown = [flag for flag in overrides if flag not in known]
    if unknown:
        raise ValueError(
            "Overridden feature flags are not registered: "
            + ", ".join(flag.value for flag in unknown)
        )
    states = []
    for feature_flag in flags:
        if feature_flag.flag in overrides:
            active = overrides[feature_flag.flag]
            reason = "forced " + ("on" if active else "off") + " in config"
        elif isinstance(feature_flag, StandardFeatureFlag):
            active = main_height >= feature_flag.min_height
            reason = (
                f"engine main height {main_height} "
                + (">=" if active else "<")
                + f" {feature_flag.min_height}"
            )
        else:
            active = False
            reason = "experimental, not forced on"
        states.append(FeatureFlagState(feature_flag, active, reason))
    return states


def active_flags(states: Sequence[FeatureFlagState]) -> FrozenSet[Enum]:
    return frozenset(state.flag for state in states if state.active)


_active: Optional[FrozenSet[Enum]] = None


def init_feature_flags(config=None, version_info=None) -> List[FeatureFlagState]:
    """
    Computes and stores the effective set of active flags that is_active() uses.

    config is a DrakrunConfig (loaded when None), version_info a DrakvufVersionInfo
    (detected from the installed engine when None: raises UnsupportedDrakvufVersion
    or DrakvufNotFound like get_drakvuf_version()). The set is kept for the life
    of the process: restart the services after replacing the engine or changing
    the config.
    """
    global _active
    if config is None:
        from .config import load_config

        config = load_config()
    if version_info is None:
        from .version_detection import get_drakvuf_version

        version_info = get_drakvuf_version(config.drakrun.override_drakvuf_main_height)
    overrides = parse_feature_flag_overrides(
        config.drakrun.override_feature_flags or ""
    )
    states = evaluate_feature_flags(version_info.main_height, overrides)
    for state in states:
        log.info(
            "Feature flag %s (%s): %s, %s",
            state.flag.value,
            state.definition.type.value,
            "active" if state.active else "inactive",
            state.reason,
        )
    _active = active_flags(states)
    return states


def is_active(flag: Enum) -> bool:
    """
    Whether the flag, a drakvuf_compat.FeatureFlags member, is in the effective
    set (computed on the first call).
    """
    if not isinstance(flag, _compat().FeatureFlags):
        raise TypeError(f"Expected a FeatureFlags member, got {flag!r}")
    if _active is None:
        init_feature_flags()
    return flag in _active
