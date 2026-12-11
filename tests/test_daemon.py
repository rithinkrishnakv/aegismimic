import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from queue import Full
from unittest.mock import MagicMock, patch

import pytest

from audit.logger import AuditLogger
from core.alert import AlertConfig, AlertManager
from core.daemon import AegisDaemon, world_writable
from core.policy import PolicyEngine
from tests.conftest import make_proc


def make_daemon(tmp_path, watch=None, **kw):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "authorized_rules:\n  - name: shells\n"
        '    exe_patterns: ["/bin/bash"]\n    users: ["youruser"]\n'
    )
    watch = watch or (tmp_path / "honey")
    dirs = watch if isinstance(watch, list) else [watch]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
    kw.setdefault("kill_grace_seconds", 0.1)
    return AegisDaemon(
        watch_dir=watch,
        policy=PolicyEngine(policy_file),
        audit=AuditLogger(tmp_path / "audit.log"),
        alerts=AlertManager(AlertConfig()),
        **kw,
    )


def test_multi_watch_dirs(tmp_path):
    d = make_daemon(tmp_path, watch=[tmp_path / "a", tmp_path / "b"])
    assert len(d.watch_dirs) == 2
    assert (tmp_path / "a" / "id_rsa").exists()
    assert (tmp_path / "b" / "id_rsa").exists()
    assert d.stats()["watch_dirs"] == [str(tmp_path / "a"), str(tmp_path / "b")]


def test_invalid_response_rejected(tmp_path):
    with pytest.raises(ValueError):
        make_daemon(tmp_path, response="nuke")


def test_protected_pids_include_init_self_ancestors(tmp_path):
    d = make_daemon(tmp_path)
    protected = d.protected_pids()
    assert 1 in protected and os.getpid() in protected
    assert os.getppid() in protected


@pytest.mark.parametrize("pid", [0, 1])
def test_never_signals_protected(tmp_path, pid):
    d = make_daemon(tmp_path)
    with patch("core.daemon.os.kill") as kill, patch("core.daemon.os.killpg") as killpg:
        assert d._terminate_process_group(pid) is False
        kill.assert_not_called()
        killpg.assert_not_called()


def test_never_signals_self(tmp_path):
    d = make_daemon(tmp_path)
    with patch("core.daemon.os.kill") as kill:
        assert d._terminate_process_group(os.getpid()) is False
        kill.assert_not_called()


def test_group_with_protected_member_falls_back_to_single(tmp_path):
    d = make_daemon(tmp_path)
    fake_pid = 987654
    with (
        patch("core.daemon.os.getpgid", return_value=5555),
        patch.object(d, "_group_members", return_value={fake_pid, 1}),
        patch("core.daemon.os.killpg") as killpg,
        patch("core.daemon.os.kill") as kill,
    ):
        kill.side_effect = [None, ProcessLookupError]
        assert d._terminate_process_group(fake_pid) is True
        killpg.assert_not_called()
        assert kill.call_args_list[0].args == (fake_pid, signal.SIGTERM)


def test_clean_group_killed_as_group(tmp_path):
    d = make_daemon(tmp_path)
    fake_pid = 987654
    with (
        patch("core.daemon.os.getpgid", return_value=5555),
        patch.object(d, "_group_members", return_value={fake_pid, fake_pid + 1}),
        patch("core.daemon.os.killpg") as killpg,
        patch("core.daemon.os.kill", side_effect=ProcessLookupError),
    ):
        assert d._terminate_process_group(fake_pid) is True
        killpg.assert_called_once_with(5555, signal.SIGTERM)


def test_own_group_never_group_killed(tmp_path):
    d = make_daemon(tmp_path)
    fake_pid = 987654
    with (
        patch("core.daemon.os.getpgid", return_value=os.getpgrp()),
        patch("core.daemon.os.killpg") as killpg,
        patch("core.daemon.os.kill", side_effect=[None, ProcessLookupError]),
    ):
        assert d._terminate_process_group(fake_pid) is True
        killpg.assert_not_called()


def test_quarantine_sends_sigstop_only(tmp_path):
    d = make_daemon(tmp_path, response="quarantine")
    fake_pid = 987654
    with (
        patch("core.daemon.os.getpgid", return_value=os.getpgrp()),
        patch("core.daemon.os.kill") as kill,
    ):
        assert d._terminate_process_group(fake_pid, response="quarantine")
        kill.assert_called_once_with(fake_pid, signal.SIGSTOP)


def _violation_daemon(tmp_path, **kw):
    d = make_daemon(tmp_path, **kw)
    d.inspector = MagicMock()
    d.inspector.get_process_info.return_value = make_proc(
        exe="/tmp/malware", user="www-data", pid=987654
    )
    return d


def test_handle_accessor_alert_mode_never_signals(tmp_path):
    d = _violation_daemon(tmp_path, response="alert")
    with patch.object(d, "_terminate_process_group") as term:
        d._handle_accessor(987654, "id_rsa")
        term.assert_not_called()
    assert d.stats()["violations"] == 1
    lines = (tmp_path / "audit.log").read_text().strip().splitlines()
    assert json.loads(lines[-1])["details"]["response"] == "alert"


def test_handle_accessor_dry_run_never_signals(tmp_path):
    d = _violation_daemon(tmp_path, dry_run=True)
    with patch.object(d, "_terminate_process_group") as term:
        d._handle_accessor(987654, "id_rsa")
        term.assert_not_called()


def test_handle_accessor_authorized_no_violation(tmp_path):
    d = make_daemon(tmp_path)
    d.inspector = MagicMock()
    d.inspector.get_process_info.return_value = make_proc()
    d._handle_accessor(4242, "id_rsa")
    assert d.stats()["authorized"] == 1
    assert d.stats()["violations"] == 0


def test_handle_accessor_dedupes_handled_pid(tmp_path):
    d = _violation_daemon(tmp_path, response="alert")
    d._handle_accessor(987654, "id_rsa")
    d._handle_accessor(987654, "id_rsa")
    assert d.stats()["violations"] == 1


def test_status_file_written(tmp_path):
    status = tmp_path / "status.json"
    d = make_daemon(tmp_path, status_file=status)
    d.write_status()
    data = json.loads(status.read_text())
    assert data["version"] == "1.0.0" and data["response"] == "kill"


def test_stop_records_stats_event(tmp_path):
    d = _violation_daemon(tmp_path, response="alert")
    d._running = True
    d._handle_accessor(987654, "id_rsa")
    d.stop()
    events = [
        json.loads(x) for x in (tmp_path / "audit.log").read_text().strip().splitlines()
    ]
    stop = [e for e in events if e["event_type"] == "DAEMON_STOP"]
    assert stop and stop[0]["details"]["stats"]["violations"] == 1


def test_world_writable_detection(tmp_path):
    target = tmp_path / "honey"
    target.mkdir()
    assert not world_writable(target)
    target.chmod(0o777)
    assert world_writable(target)


def test_tamper_check_warns(tmp_path):
    d = make_daemon(tmp_path)
    (tmp_path / "honey").chmod(0o777)
    warnings = d.check_tamper()
    assert any("world-writable" in w for w in warnings)


def test_bounded_queue_drops_counted(tmp_path):
    d = make_daemon(tmp_path, queue_maxsize=1)
    d._event_queue.put_nowait((0, "p", "f", []))
    with pytest.raises(Full):
        d._event_queue.put_nowait((0, "p", "f", []))


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
def test_real_child_quarantine_and_kill(tmp_path):
    """Only ever signals our own spawned sleep children."""
    d = make_daemon(tmp_path, response="quarantine")
    child = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        assert d._terminate_process_group(child.pid, response="quarantine")
        time.sleep(0.2)
        state = Path(f"/proc/{child.pid}/stat").read_text()
        assert state[state.rfind(")") + 2] == "T"  # stopped
        os.kill(child.pid, signal.SIGCONT)
        assert d._terminate_process_group(child.pid, response="kill")
        child.wait(timeout=5)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
