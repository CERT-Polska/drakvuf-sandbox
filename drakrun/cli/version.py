import logging

import click

from drakrun.lib.version_detection import (
    DrakvufNotFound,
    UnsupportedDrakvufVersion,
    get_drakvuf_version,
)
from drakrun.lib.xl_cfg_check import get_xen_version, warn_about_xl_cfg_template
from drakrun.version import __version__

log = logging.getLogger(__name__)


@click.command("version", help="Show Drakvuf and Drakvuf Sandbox version information")
def version():
    log.info("DRAKVUF Sandbox version: %s", __version__)
    drakvuf_ok = True
    try:
        drakvuf_version = get_drakvuf_version()
    except DrakvufNotFound:
        drakvuf_ok = False
        log.warning("DRAKVUF engine binary ('drakvuf') was not found")
    except UnsupportedDrakvufVersion as e:
        drakvuf_ok = False
        log.warning("Installed DRAKVUF engine is not supported: %s", e)
    else:
        log.info(
            "DRAKVUF version: %s-%d-%s",
            drakvuf_version.project_version,
            drakvuf_version.main_height,
            drakvuf_version.commit,
        )
        log.info(" - Debug build: %s", drakvuf_version.debug_build)

    xen_version = get_xen_version()
    log.info(
        "Xen version: %s",
        "%d.%d" % xen_version if xen_version else "unknown (xl info failed)",
    )
    warn_about_xl_cfg_template()

    if not drakvuf_ok:
        raise click.exceptions.Exit(1)
