import pathlib
from typing import Any, Literal

from pydantic import BaseModel

from drakrun.lib.config import DrakrunConfig

StartMethod = Literal["createproc", "shellexec", "runas"]


class AnalysisOptions(BaseModel):
    # Host sample path (local filesystem or None when using S3)
    host_sample_path: pathlib.Path | None = None
    # Filename of the uploaded sample (archive name for archives, executable for normal files)
    sample_filename: str | None = None
    # Guest VM: entry path inside archive (e.g., "setup/setup.exe")
    guest_archive_entry_path: str | None = None
    # Target directory on guest VM (where files will be placed)
    guest_target_directory: pathlib.PureWindowsPath = pathlib.PureWindowsPath("%USERPROFILE%\\Desktop\\")
    # Working directory set for the sample during execution
    # Default is resolved guest_target_directory
    guest_working_directory: pathlib.PureWindowsPath | None = None
    # Start command to run on the VM
    start_command: list[str] | str | None = None
    # Start method to run start command
    start_method: StartMethod | None = None
    # Preset of defaults to be used for analysis
    preset: str | None = None
    # Plugins to enable
    plugins: list[str]
    # Alternative hooks list for apimon
    apimon_hooks_path: pathlib.Path | None = None
    # Alternative syscall list for apimon
    syscall_hooks_path: pathlib.Path | None = None
    # Analysis timeout
    timeout: int | None = None
    # Job timeout leeway for worker
    job_timeout_leeway: int | None = None
    # networking: Enable Internet access
    net_enable: bool
    # extra arguments for Drakvuf command line
    extra_drakvuf_args: dict[str, Any] | None = None
    # extra directories to create in output dir
    extra_output_subdirs: list[str] | None = None
    # Don't restore/destroy the VM
    no_vm_restore: bool | None = None
    # Don't run a post-restore script
    no_post_restore: bool | None = None
    # Don't make screenshots during analysis
    no_screenshotter: bool | None = None
    # If .zip archive is passed, extract it before analysis
    extract_archive: bool | None = None
    # Archive password for 'extract_archive' function
    archive_password: str | None = None

    @staticmethod
    def _apply_defaults(config: DrakrunConfig, options: dict[str, Any]) -> dict[str, Any]:
        defaults = config.get_drakrun_defaults(options.get("preset"))
        if not config.network.net_enable:
            # If network access is globally disabled, enforce net_enable=False
            net_enable = False
        else:
            # If network access is globally enabled, use value from options
            net_enable = options.get("net_enable", defaults.net_enable)
            # If unset, set True
            if net_enable is None:
                net_enable = True
        defaults_dict = dict(defaults)
        return {
            **options,
            **{
                key: (options.get(key) if options.get(key) is not None else defaults_dict[key]) for key in defaults_dict
            },
            **dict(net_enable=net_enable),
        }

    @classmethod
    def with_config_defaults(cls, config: DrakrunConfig, **kwargs):
        return cls(
            **cls._apply_defaults(config, kwargs),
        )

    def to_dict(self, exclude_none=True):
        return self.model_dump(
            mode="json",
            exclude={"vm_id", "output_dir"},
            exclude_none=exclude_none,
        )
