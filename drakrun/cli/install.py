import logging
import secrets
import shutil
import string
import subprocess

import click

from drakrun.lib.config import load_config
from drakrun.lib.install_info import InstallInfo
from drakrun.lib.paths import (
    INSTALL_INFO_PATH,
    SNAPSHOT_DIR,
    initialize_config_files,
    make_dirs,
)
from drakrun.lib.storage import REGISTERED_BACKEND_NAMES, get_storage_backend
from drakrun.lib.vm import VirtualMachine

from .banner import banner
from .check_root import check_root
from .sanity_check import sanity_check

log = logging.getLogger(__name__)


def bake_unattended_iso(xml_path: str, iso_path: str) -> None:
    """Bake autounattend.xml into an ISO attached during Windows installation."""
    log.info("Baking unattended.iso for automated installation")
    if not shutil.which("genisoimage"):
        log.error("genisoimage not found, --unattended-xml requires it.")
        raise click.Abort()
    try:
        subprocess.check_output(
            ["genisoimage", "-J", "-r", "-o", iso_path, xml_path],
            stderr=subprocess.STDOUT,
        )
    except subprocess.CalledProcessError:
        log.exception("Failed to generate unattended.iso.")
        raise click.Abort()


@click.command(help="Install guest Virtual Machine", no_args_is_help=True)
@click.argument("iso_path", type=click.Path(exists=True, resolve_path=True))
@click.option(
    "--vcpus",
    "vcpus",
    default=2,
    type=int,
    show_default=True,
    help="Number of vCPUs per single VM",
)
@click.option(
    "--memory",
    "memory",
    default=4096,
    type=int,
    show_default=True,
    help="Memory per single VM (in MB)",
)
@click.option(
    "--storage-backend",
    "storage_backend",
    type=click.Choice(REGISTERED_BACKEND_NAMES, case_sensitive=False),
    default="qcow2",
    show_default=True,
    help="Storage backend type",
    is_eager=True,
)
@click.option(
    "--disk-size", "disk_size", default="100G", show_default=True, help="Disk size"
)
@click.option(
    "--zfs-tank-name",
    "zfs_tank_name",
    help="Tank name (only for ZFS storage backend)",
)
@click.option(
    "--lvm-volume-group",
    "lvm_volume_group",
    help="Volume group (only for lvm storage backend)",
)
@click.option(
    "--unattended-xml",
    "unattended_xml",
    type=click.Path(exists=True, resolve_path=True),
    help="Path to autounattend.xml for automated Windows install",
)
@click.option(
    "--unattended-iso",
    "unattended_iso",
    type=click.Path(exists=True, resolve_path=True),
    help="Path to a prebuilt unattended.iso (contains autounattend.xml at its root) "
    "for automated Windows install. Mutually exclusive with --unattended-xml.",
)
@check_root
def install(
    vcpus,
    memory,
    storage_backend,
    disk_size,
    iso_path,
    zfs_tank_name,
    lvm_volume_group,
    unattended_xml,
    unattended_iso,
):
    if unattended_xml and unattended_iso:
        logging.error("--unattended-xml and --unattended-iso are mutually exclusive")
        raise click.Abort()
    if storage_backend == "lvm" and lvm_volume_group is None:
        logging.error("lvm storage backend requires --lvm-volume-group")
        raise click.Abort()
    if storage_backend == "zfs" and zfs_tank_name is None:
        logging.error("zfs storage backend requires --zfs-tank-name")
        raise click.Abort()

    sanity_check()
    make_dirs()
    initialize_config_files()

    config = load_config()

    log.info("Performing installation...")
    passwd_characters = string.ascii_letters + string.digits
    vnc_passwd = "".join(secrets.choice(passwd_characters) for _ in range(8))
    unattended_iso_path = None
    if unattended_xml:
        unattended_iso_path = str(SNAPSHOT_DIR / "unattended.iso")
        bake_unattended_iso(unattended_xml, unattended_iso_path)
    elif unattended_iso:
        unattended_iso_path = unattended_iso

    install_info = InstallInfo(
        vcpus=vcpus,
        memory=memory,
        storage_backend=storage_backend,
        disk_size=disk_size,
        vnc_passwd=vnc_passwd,
        zfs_tank_name=zfs_tank_name,
        lvm_volume_group=lvm_volume_group,
        unattended_iso_path=unattended_iso_path,
    )
    install_info.save(INSTALL_INFO_PATH)

    backend = get_storage_backend(install_info)

    vm0 = VirtualMachine(
        vm_id=0, install_info=install_info, network_conf=config.network
    )
    # Ensure VM0 is destroyed
    vm0.destroy()

    backend.initialize_vm0_volume(disk_size)

    vm0.create(iso_path=iso_path)

    banner(
        f"""
        Initial VM setup is complete and the vm-0 was launched.
        Please now VNC to the port 5900 on this machine to perform Windows installation.
        After you have installed Windows and booted it to the desktop, please execute:
        # drakrun postinstall
        Your configured VNC password is:
        {vnc_passwd}
        Please note that on some machines, system installer may boot for up to 10 minutes
        and may look unresponsive during the process. Please be patient.
    """
    )
