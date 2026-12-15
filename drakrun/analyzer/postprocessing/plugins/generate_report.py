import logging
from pathlib import Path
from typing import Dict, Optional

import msgspec

from ..process_tree import ProcessTree
from .plugin_base import PostprocessContext

logger = logging.getLogger(__name__)


def get_inject_info(analysis_dir: Path, process_tree: Optional[ProcessTree]) -> Dict:
    inject_file = analysis_dir / "inject.log"
    if not inject_file.exists():
        return {}
    with inject_file.open("r") as f:
        inject = msgspec.json.decode(f.read().strip())
    status = inject.get("Status")
    if status == "Success":
        pid = inject.get("InjectedPid")
        timestamp = inject.get("TimeStamp")
        if pid and process_tree and timestamp:
            # DRAKVUF starts its plugins before the injection since 341ba3d,
            # so the injected process may be one created during the analysis
            # and not one that was already running at the first event.
            process = process_tree.get_process_started_before(pid, float(timestamp))
        elif pid and process_tree:
            process = process_tree.get_process_for_evtid(pid, 0)
        else:
            process = None
        inject_info = {
            "status": inject["Status"],
            "process_name": inject.get("ProcessName"),
            "arguments": inject.get("Arguments"),
            "pid": pid,
            "process": process.seqid if process else None,
        }
    elif status == "Error":
        inject_info = {
            "status": inject["Status"],
            "error_code": inject.get("ErrorCode"),
            "error": inject.get("Error"),
        }
    else:
        logger.warning("Unknown status found in inject.log")
        inject_info = {}

    return inject_info


def generate_report(context: PostprocessContext) -> None:
    analysis_dir = context.analysis_dir
    process_tree = context._process_tree
    report = {
        "info": context.metadata.store_to_dict(),
        "startup": get_inject_info(analysis_dir, process_tree),
        **context.report,
    }

    with (analysis_dir / "report.json").open("wb") as f:
        f.write(msgspec.json.format(msgspec.json.encode(report), indent=2))
