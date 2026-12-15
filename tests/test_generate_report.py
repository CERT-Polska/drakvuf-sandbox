import io
import json

from drakrun.analyzer.postprocessing.plugins.generate_report import get_inject_info
from drakrun.analyzer.postprocessing.process_tree import tree_from_log

SAMPLE_PID = 5448
SAMPLE_PATH = "C:\\Users\\user\\Desktop\\sample.exe"


def _running(pid, ppid, name):
    return {"Plugin": "procmon", "PID": pid, "PPID": ppid, "RunningProcess": name}


def _created(ts, evtid, pid, new_pid, image):
    return {
        "Plugin": "procmon",
        "TimeStamp": ts,
        "PID": pid,
        "PPID": 4,
        "Method": "NtCreateUserProcess",
        "EventUID": hex(evtid),
        "Status": "0x0",
        "NewPid": new_pid,
        "CommandLine": "",
        "ImagePathName": image,
    }


def _exited(ts, evtid, pid):
    return {
        "Plugin": "procmon",
        "TimeStamp": ts,
        "PID": pid,
        "PPID": 4,
        "Method": "MmCleanProcessAddressSpace",
        "EventUID": hex(evtid),
        "ExitPid": pid,
    }


def _inject_info(tmp_path, procmon_entries, inject_ts="1000.500000"):
    inject = {
        "Plugin": "inject",
        "TimeStamp": inject_ts,
        "Method": "ShellExec",
        "Status": "Success",
        "ProcessName": SAMPLE_PATH,
        "Arguments": "",
        "InjectedPid": SAMPLE_PID,
        "InjectedTid": 0,
    }
    (tmp_path / "inject.log").write_text(json.dumps(inject) + "\n")
    log = io.StringIO("".join(json.dumps(entry) + "\n" for entry in procmon_entries))
    process_tree = tree_from_log(log)
    return get_inject_info(tmp_path, process_tree), process_tree


def test_injected_process_running_before_plugins_started(tmp_path):
    # DRAKVUF before 341ba3d: the sample is injected first, plugins see it as running
    info, tree = _inject_info(
        tmp_path,
        [
            _running(700, 4, "explorer.exe"),
            _running(SAMPLE_PID, 700, "sample.exe"),
        ],
    )
    assert tree.processes[info["process"]].procname == "sample.exe"


def test_injected_process_created_after_plugins_started(tmp_path):
    # DRAKVUF since 341ba3d: plugins are started first and log the creation of the sample
    info, tree = _inject_info(
        tmp_path,
        [
            _running(700, 4, "explorer.exe"),
            _created("1000.100000", 0x10, 700, SAMPLE_PID, SAMPLE_PATH),
        ],
    )
    assert tree.processes[info["process"]].procname == SAMPLE_PATH


def test_injected_process_exited_before_injection_was_reported(tmp_path):
    info, tree = _inject_info(
        tmp_path,
        [
            _running(700, 4, "explorer.exe"),
            _created("1000.100000", 0x10, 700, SAMPLE_PID, SAMPLE_PATH),
            _exited("1000.200000", 0x20, SAMPLE_PID),
        ],
    )
    assert tree.processes[info["process"]].procname == SAMPLE_PATH


def test_injected_pid_reused_later(tmp_path):
    info, tree = _inject_info(
        tmp_path,
        [
            _running(700, 4, "explorer.exe"),
            _created("1000.100000", 0x10, 700, SAMPLE_PID, SAMPLE_PATH),
            _exited("1001.000000", 0x20, SAMPLE_PID),
            _created("1002.000000", 0x30, 700, SAMPLE_PID, "C:\\other.exe"),
        ],
    )
    assert tree.processes[info["process"]].procname == SAMPLE_PATH
