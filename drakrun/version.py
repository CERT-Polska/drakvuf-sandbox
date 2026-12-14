import os

__version__ = "0.21.1"


def get_version() -> str:
    """Return package version, optionally suffixed per DRAKRUN_VERSION_TAG."""
    tag = os.getenv("DRAKRUN_VERSION_TAG")
    if tag:
        return __version__ + "+" + tag
    return __version__
