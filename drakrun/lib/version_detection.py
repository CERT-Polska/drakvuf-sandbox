"""
Detection of the DRAKVUF engine version. The minimum supported engine is defined
in drakvuf_compat.py.
"""

import dataclasses
import re
import subprocess

from . import drakvuf_compat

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


def parse_drakvuf_version(help_string: str) -> DrakvufVersionInfo:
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
    if match.group("main_height") == "unknown":
        raise UnsupportedDrakvufVersion(
            "DRAKVUF engine was built without the main branch history, "
            "so its main height is unknown. Rebuild it from a full clone "
            "of the DRAKVUF repository (with origin/main) or set the height "
            "with 'meson setup -Dmain-height=N'."
        )
    version_info = DrakvufVersionInfo(
        project_version=match.group("project_version"),
        main_height=int(match.group("main_height")),
        commit=match.group("commit"),
        debug_build="-v, --verbose" in help_string,
    )
    if version_info.main_height < minimum_main_height:
        raise UnsupportedDrakvufVersion(
            f"DRAKVUF engine is too old: main height is {version_info.main_height}, "
            f"minimum supported main height is {minimum_main_height}."
        )
    return version_info


def get_drakvuf_version() -> DrakvufVersionInfo:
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
    return parse_drakvuf_version(output.stderr)
