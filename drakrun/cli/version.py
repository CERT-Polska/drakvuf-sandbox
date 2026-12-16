import logging

import click

from drakrun.lib.config import load_config
from drakrun.lib.feature_flags import (
    evaluate_feature_flags,
    parse_feature_flag_overrides,
)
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
    # The version is shown also without a valid config, only without its overrides
    try:
        drakrun_config = load_config().drakrun
        main_height_override = drakrun_config.override_drakvuf_main_height
        feature_flag_overrides = drakrun_config.override_feature_flags or ""
    except Exception as e:
        log.warning("Configuration not loaded, its overrides are not applied: %s", e)
        main_height_override = None
        feature_flag_overrides = ""

    drakvuf_ok = True
    try:
        drakvuf_version = get_drakvuf_version(main_height_override)
    except DrakvufNotFound:
        drakvuf_ok = False
        log.warning("DRAKVUF engine binary ('drakvuf') was not found")
    except UnsupportedDrakvufVersion as e:
        drakvuf_ok = False
        log.warning("Installed DRAKVUF engine is not supported: %s", e)
    else:
        detected_main_height = (
            drakvuf_version.detected_main_height
            if drakvuf_version.main_height_overridden
            else drakvuf_version.main_height
        )
        log.info(
            "DRAKVUF version: %s-%s-%s",
            drakvuf_version.project_version,
            "unknown" if detected_main_height is None else detected_main_height,
            drakvuf_version.commit,
        )
        if drakvuf_version.main_height_overridden:
            log.info(
                " - Main height: %d (override_drakvuf_main_height in config.toml)",
                drakvuf_version.main_height,
            )
        log.info(" - Debug build: %s", drakvuf_version.debug_build)
        for state in evaluate_feature_flags(
            drakvuf_version.main_height,
            parse_feature_flag_overrides(feature_flag_overrides),
        ):
            log.info(
                " - Feature flag %s (%s): %s, %s",
                state.flag.value,
                state.definition.type.value,
                "active" if state.active else "inactive",
                state.reason,
            )

    xen_version = get_xen_version()
    log.info(
        "Xen version: %s",
        "%d.%d" % xen_version if xen_version else "unknown (xl info failed)",
    )
    warn_about_xl_cfg_template()

    if not drakvuf_ok:
        raise click.exceptions.Exit(1)
