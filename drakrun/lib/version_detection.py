"""
Detection of the DRAKVUF engine version. The minimum supported engine is defined
in drakvuf_compat.py.
"""

import dataclasses
import logging
import re
import subprocess
from typing import Optional

from . import drakvuf_compat

log = logging.getLogger(__name__)

# First line printed by DRAKVUF since tklengyel/drakvuf#1930:
# "<timestamp> DRAKVUF v<project version>-<main height>-<commit hash> Copyright ..."
# where unknown elements are reported as "unknown". The whole line must match.
DRAKVUF_HEADER_RE = re.compile(
    r"\d+\.\d{6} DRAKVUF v(?P<project_version>\d+\.\d+)"
    r"-(?P<main_height>\d+|unknown)-(?P<commit>[0-9a-f]+|unknown)"
    r" Copyright \(C\) \d{4}-\d{4} Tamas K Lengyel",
    re.ASCII,
)


class UnsupportedDrakvufVersion(RuntimeError):
    pass


class DrakvufNotFound(RuntimeError):
    pass


@dataclasses.dataclass(frozen=True)
class DrakvufVersionInfo:
    project_version: str
    main_height: int
    commit: str
    debug_build: bool
    # With override_drakvuf_main_height set in config.toml, main_height is the
    # override and detected_main_height the one reported by the engine
    # (None: "unknown"); without it both are the reported one.
    detected_main_height: Optional[int] = None
    main_height_overridden: bool = False


def parse_drakvuf_version(
    help_string: str, main_height_override: Optional[int] = None
) -> DrakvufVersionInfo:
    """
    main_height_override (override_drakvuf_main_height in config.toml) takes
    precedence over the main height that the engine reports, also over "unknown".
    The header must still be recognized: engines that print an older header are
    older than the minimum supported one anyway.
    """
    minimum_main_height = drakvuf_compat.MINIMUM_DRAKVUF_MAIN_HEIGHT
    # splitlines() accepts every line separator (\n, \r\n, \r, ...)
    lines = help_string.splitlines()
    header = lines[0] if lines else ""
    match = DRAKVUF_HEADER_RE.fullmatch(header)
    if not match:
        raise UnsupportedDrakvufVersion(
            "DRAKVUF version header is not recognized, the engine is probably "
            "too old: the header should report the main branch height. Minimum "
            f"supported main height is {minimum_main_height}. "
            f"Version header is: {header!r}"
        )
    detected_main_height = (
        None
        if match.group("main_height") == "unknown"
        else int(match.group("main_height"))
    )
    if main_height_override is not None:
        main_height = main_height_override
        if detected_main_height != main_height_override:
            log.warning(
                "DRAKVUF engine reports main height %s, using %d from "
                "override_drakvuf_main_height in config.toml instead",
                "unknown" if detected_main_height is None else detected_main_height,
                main_height_override,
            )
    elif detected_main_height is None:
        raise UnsupportedDrakvufVersion(
            "DRAKVUF engine was built without the main branch history, "
            "so its main height is unknown. Rebuild it from a full clone "
            "of the DRAKVUF repository (with origin/main), set the height "
            "with 'meson setup -Dmain-height=N', or set "
            "override_drakvuf_main_height in the [drakrun] section of config.toml."
        )
    else:
        main_height = detected_main_height
    version_info = DrakvufVersionInfo(
        project_version=match.group("project_version"),
        main_height=main_height,
        commit=match.group("commit"),
        debug_build="-v, --verbose" in help_string,
        detected_main_height=detected_main_height,
        main_height_overridden=main_height_override is not None,
    )
    if version_info.main_height < minimum_main_height:
        raise UnsupportedDrakvufVersion(
            f"DRAKVUF engine is too old: main height is {version_info.main_height}"
            + (
                " (from override_drakvuf_main_height in config.toml)"
                if version_info.main_height_overridden
                else ""
            )
            + f", minimum supported main height is {minimum_main_height}."
        )
    return version_info


def get_drakvuf_version(
    main_height_override: Optional[int] = None,
) -> DrakvufVersionInfo:
    try:
        output = subprocess.run(
            ["drakvuf", "-h"],
            capture_output=True,
            encoding="utf-8",
        )
    except FileNotFoundError:
        raise DrakvufNotFound(
            "Failed to execute 'drakvuf -h' command. "
            "Make sure you have Drakvuf installed."
        )
    return parse_drakvuf_version(output.stderr, main_height_override)
