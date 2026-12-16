import pytest

from drakrun.lib.drakvuf_compat import MINIMUM_DRAKVUF_MAIN_HEIGHT
from drakrun.lib.version_detection import (
    DrakvufNotFound,
    UnsupportedDrakvufVersion,
    get_drakvuf_version,
    parse_drakvuf_version,
)

USAGE = (
    "Required input:\n"
    "\t -r <path to json>         The Rekall profile of the OS kernel\n"
    "\t -v, --verbose             Turn on verbose (debug) output\n"
)


def _help(version):
    return (
        f"1797424512.661881 DRAKVUF v{version} "
        "Copyright (C) 2014-2024 Tamas K Lengyel\n" + USAGE
    )


def test_supported_version():
    info = parse_drakvuf_version(_help(f"1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT}-640e266"))
    assert info.project_version == "1.1"
    assert info.main_height == MINIMUM_DRAKVUF_MAIN_HEIGHT
    assert info.commit == "640e266"
    assert info.debug_build


def test_newer_version_with_unknown_commit():
    info = parse_drakvuf_version(
        _help(f"1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT + 100}-unknown")
    )
    assert info.main_height == MINIMUM_DRAKVUF_MAIN_HEIGHT + 100
    assert info.commit == "unknown"


def test_release_build():
    help_string = _help(f"1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT}-640e266").replace(
        "\t -v, --verbose             Turn on verbose (debug) output\n", ""
    )
    assert not parse_drakvuf_version(help_string).debug_build


@pytest.mark.parametrize(
    "version",
    [
        # Formats used before tklengyel/drakvuf#1930
        "1.1-git20261215221915+341ba3d-1",
        "1.1-f46a733",
        "1.1",
    ],
)
def test_old_version_format(version):
    with pytest.raises(UnsupportedDrakvufVersion, match="not recognized"):
        parse_drakvuf_version(_help(version))


def test_older_main_height():
    with pytest.raises(UnsupportedDrakvufVersion, match="too old"):
        parse_drakvuf_version(_help(f"1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT - 1}-0d32743"))


def test_unrecognized_project_version():
    with pytest.raises(UnsupportedDrakvufVersion, match="not recognized"):
        parse_drakvuf_version(_help(f"1.1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT}-640e266"))


def test_unknown_main_height():
    with pytest.raises(UnsupportedDrakvufVersion, match="main height is unknown"):
        parse_drakvuf_version(_help("1.1-unknown-640e266"))


def test_empty_output():
    with pytest.raises(UnsupportedDrakvufVersion, match="not recognized"):
        parse_drakvuf_version("")


SUPPORTED_HEADER = (
    f"1797424512.661881 DRAKVUF v1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT}-640e266 "
    "Copyright (C) 2014-2024 Tamas K Lengyel"
)


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_any_newline(newline):
    help_string = newline.join([SUPPORTED_HEADER, *USAGE.splitlines(), ""])
    info = parse_drakvuf_version(help_string)
    assert info.main_height == MINIMUM_DRAKVUF_MAIN_HEIGHT
    assert info.debug_build


def test_header_without_newline():
    info = parse_drakvuf_version(SUPPORTED_HEADER)
    assert info.main_height == MINIMUM_DRAKVUF_MAIN_HEIGHT


@pytest.mark.parametrize(
    "help_string",
    [
        # Something before or after the header in the same line
        "x" + SUPPORTED_HEADER + "\n",
        SUPPORTED_HEADER + " \n",
        SUPPORTED_HEADER + "x\n",
        # No timestamp
        SUPPORTED_HEADER.split(" ", 1)[1] + "\n",
        # Header not in the first line
        "\n" + SUPPORTED_HEADER + "\n",
        "Some warning\n" + SUPPORTED_HEADER + "\n",
        # Non-ASCII digits in the main height
        SUPPORTED_HEADER.replace(str(MINIMUM_DRAKVUF_MAIN_HEIGHT), "١٥٠٩") + "\n",
    ],
)
def test_header_must_match_whole_first_line(help_string):
    with pytest.raises(UnsupportedDrakvufVersion, match="not recognized"):
        parse_drakvuf_version(help_string)


def test_drakvuf_not_installed(monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(DrakvufNotFound, match="Failed to execute 'drakvuf -h'"):
        get_drakvuf_version()


def test_main_height_override_replaces_unknown(caplog):
    info = parse_drakvuf_version(
        _help("1.1-unknown-640e266"), main_height_override=MINIMUM_DRAKVUF_MAIN_HEIGHT
    )
    assert info.main_height == MINIMUM_DRAKVUF_MAIN_HEIGHT
    assert info.detected_main_height is None
    assert info.main_height_overridden
    assert "reports main height unknown" in caplog.text


def test_main_height_override_takes_precedence(caplog):
    info = parse_drakvuf_version(
        _help(f"1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT - 1}-0d32743"),
        main_height_override=MINIMUM_DRAKVUF_MAIN_HEIGHT + 10,
    )
    assert info.main_height == MINIMUM_DRAKVUF_MAIN_HEIGHT + 10
    assert info.detected_main_height == MINIMUM_DRAKVUF_MAIN_HEIGHT - 1


def test_main_height_override_equal_to_detected(caplog):
    info = parse_drakvuf_version(
        _help(f"1.1-{MINIMUM_DRAKVUF_MAIN_HEIGHT}-640e266"),
        main_height_override=MINIMUM_DRAKVUF_MAIN_HEIGHT,
    )
    assert info.main_height_overridden
    assert "override_drakvuf_main_height" not in caplog.text


def test_main_height_override_below_minimum():
    with pytest.raises(UnsupportedDrakvufVersion, match="from override_drakvuf"):
        parse_drakvuf_version(
            _help("1.1-unknown-640e266"),
            main_height_override=MINIMUM_DRAKVUF_MAIN_HEIGHT - 1,
        )


def test_main_height_override_needs_recognized_header():
    with pytest.raises(UnsupportedDrakvufVersion, match="not recognized"):
        parse_drakvuf_version(
            _help("1.1-f46a733"), main_height_override=MINIMUM_DRAKVUF_MAIN_HEIGHT
        )


def test_unknown_main_height_suggests_override():
    with pytest.raises(UnsupportedDrakvufVersion, match="override_drakvuf_main_height"):
        parse_drakvuf_version(_help("1.1-unknown-640e266"))
