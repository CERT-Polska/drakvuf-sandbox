import json
import logging

from drakrun.analyzer.postprocessing.indexer import index_log_file, scattered_read_file
from drakrun.analyzer.postprocessing.process_tree import Process, ProcessTree


def _make_process(
    seqid: int,
    pid: int,
    evtid_from,
    evtid_to=None,
    ppid: int = 4,
    procname: str = "sample.exe",
) -> Process:
    return Process(
        seqid=seqid,
        pid=pid,
        ppid=ppid,
        ts_from=float(evtid_from or 0),
        ts_to=float(evtid_to) if evtid_to is not None else None,
        evtid_from=evtid_from,
        evtid_to=evtid_to,
        exit_code=None,
        exit_code_str=None,
        killed_by=None,
        procname=procname,
        args=[],
    )


def _write_log(path, entries):
    lines = [json.dumps(entry) + "\n" for entry in entries]
    path.write_bytes("".join(lines).encode("utf-8"))


def _read_indexed_evtids(log_path, blocks):
    with log_path.open("rb") as f:
        raw = b"".join(scattered_read_file(f, blocks))
    return [json.loads(line)["EventUID"] for line in raw.decode("utf-8").splitlines()]


def test_exact_range_match(tmp_path):
    tree = ProcessTree()
    tree.processes = [
        _make_process(seqid=0, pid=100, evtid_from=10, evtid_to=30),
    ]
    log_path = tmp_path / "syscall.log"
    _write_log(
        log_path,
        [
            {"PID": 100, "EventUID": "0xa", "Method": "NtOpenFile"},
            {"PID": 100, "EventUID": "0x14", "Method": "NtOpenFile"},
            {"PID": 100, "EventUID": "0x1e", "Method": "NtClose"},
        ],
    )

    index = index_log_file(log_path, tree, key="Method")

    assert list(index.keys()) == [0]
    assert index[0]["values"] == ["NtOpenFile", "NtClose"]
    assert index[0]["mapping"] == [0, 1]
    assert _read_indexed_evtids(log_path, index[0]["blocks"]) == [
        "0xa",
        "0x14",
        "0x1e",
    ]


def test_pre_creation_events_and_transition_to_normal_events(tmp_path, caplog):
    tree = ProcessTree()
    tree.processes = [
        _make_process(seqid=0, pid=200, evtid_from=50, evtid_to=100),
    ]
    log_path = tmp_path / "apimon.log"
    _write_log(
        log_path,
        [
            {"PID": 200, "EventUID": "0x2d", "Method": "LdrLoadDll"},
            {"PID": 200, "EventUID": "0x30", "Method": "LdrLoadDll"},
            {"PID": 200, "EventUID": "0x32", "Method": "NtCreateFile"},
            {"PID": 200, "EventUID": "0x40", "Method": "NtClose"},
        ],
    )

    with caplog.at_level(logging.ERROR):
        index = index_log_file(log_path, tree, key="Method")

    assert not caplog.records
    assert list(index.keys()) == [0]
    assert _read_indexed_evtids(log_path, index[0]["blocks"]) == [
        "0x2d",
        "0x30",
        "0x32",
        "0x40",
    ]


def test_pid_reuse_gap_assigns_to_closest_future_process(tmp_path, caplog):
    tree = ProcessTree()
    tree.processes = [
        _make_process(seqid=0, pid=300, evtid_from=10, evtid_to=50),
        _make_process(seqid=1, pid=300, evtid_from=100, evtid_to=150),
        _make_process(seqid=2, pid=300, evtid_from=200, evtid_to=None),
    ]
    log_path = tmp_path / "syscall.log"
    _write_log(
        log_path,
        [
            {"PID": 300, "EventUID": "0x14", "Method": "NtReadFile"},
            {"PID": 300, "EventUID": "0x5a", "Method": "NtOpenKey"},
            {"PID": 300, "EventUID": "0x5f", "Method": "NtOpenKey"},
            {"PID": 300, "EventUID": "0x64", "Method": "NtCreateFile"},
            {"PID": 300, "EventUID": "0xc0", "Method": "NtQueryValueKey"},
            {"PID": 300, "EventUID": "0xd0", "Method": "NtClose"},
        ],
    )

    with caplog.at_level(logging.ERROR):
        index = index_log_file(log_path, tree, key="Method")

    assert not caplog.records
    assert set(index.keys()) == {0, 1, 2}
    assert _read_indexed_evtids(log_path, index[0]["blocks"]) == ["0x14"]
    assert _read_indexed_evtids(log_path, index[1]["blocks"]) == [
        "0x5a",
        "0x5f",
        "0x64",
    ]
    assert _read_indexed_evtids(log_path, index[2]["blocks"]) == ["0xc0", "0xd0"]


def test_get_next_process_for_evtid_picks_smallest_evtid_from_when_unsorted():
    tree = ProcessTree()
    later = _make_process(seqid=0, pid=400, evtid_from=200, evtid_to=300)
    closest = _make_process(seqid=1, pid=400, evtid_from=100, evtid_to=150)
    earlier = _make_process(seqid=2, pid=400, evtid_from=10, evtid_to=50)
    tree.processes = [later, closest, earlier]

    assert tree.get_next_process_for_evtid(400, 60) is closest
    assert tree.get_next_process_for_evtid(400, 150) is later
    assert tree.get_next_process_for_evtid(400, 200) is None


def test_get_next_process_for_evtid_ignores_none_evtid_from():
    tree = ProcessTree()
    without_start = _make_process(seqid=0, pid=500, evtid_from=None, evtid_to=None)
    tree.processes = [without_start]

    assert tree.get_next_process_for_evtid(500, 10) is None

    valid_future = _make_process(seqid=1, pid=500, evtid_from=80, evtid_to=120)
    tree.processes.append(valid_future)

    assert tree.get_next_process_for_evtid(500, 10) is valid_future


def test_unknown_pid_logs_error_and_skips_entry(tmp_path, caplog):
    tree = ProcessTree()
    tree.processes = [
        _make_process(seqid=0, pid=600, evtid_from=10, evtid_to=50),
    ]
    log_path = tmp_path / "syscall.log"
    _write_log(
        log_path,
        [
            {"PID": 999, "EventUID": "0x14", "Method": "NtOpenFile"},
            {"PID": 600, "EventUID": "0x1e", "Method": "NtClose"},
        ],
    )

    with caplog.at_level(logging.ERROR):
        index = index_log_file(log_path, tree, key="Method")

    assert any("Failed to process entry" in record.message for record in caplog.records)
    assert list(index.keys()) == [0]
    assert _read_indexed_evtids(log_path, index[0]["blocks"]) == ["0x1e"]


def test_event_after_final_process_exit_logs_error_and_skips_entry(tmp_path, caplog):
    tree = ProcessTree()
    tree.processes = [
        _make_process(seqid=0, pid=700, evtid_from=10, evtid_to=50),
    ]
    log_path = tmp_path / "syscall.log"
    _write_log(
        log_path,
        [
            {"PID": 700, "EventUID": "0x20", "Method": "NtOpenFile"},
            {"PID": 700, "EventUID": "0x40", "Method": "NtClose"},
        ],
    )

    with caplog.at_level(logging.ERROR):
        index = index_log_file(log_path, tree, key="Method")

    assert any("Failed to process entry" in record.message for record in caplog.records)
    assert list(index.keys()) == [0]
    assert _read_indexed_evtids(log_path, index[0]["blocks"]) == ["0x20"]


def test_get_process_for_evtid_behavior_unchanged():
    tree = ProcessTree()
    running = _make_process(seqid=0, pid=801, evtid_from=0, evtid_to=None)
    created = _make_process(seqid=1, pid=800, evtid_from=50, evtid_to=100)
    tree.processes = [running, created]

    assert tree.get_process_for_evtid(801, 0) is running
    assert tree.get_process_for_evtid(800, 0) is None
    assert tree.get_process_for_evtid(800, 49) is None
    assert tree.get_process_for_evtid(800, 50) is created
    assert tree.get_process_for_evtid(800, 100) is created
    assert tree.get_process_for_evtid(800, 101) is None
