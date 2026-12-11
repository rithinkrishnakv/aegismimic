import os

import pytest

import aegismimic
from core.process import ProcessInspector
from core.snapshot import SnapshotManager


def test_inspector_self():
    info = ProcessInspector().get_process_info(os.getpid())
    assert info is not None
    assert info.pid == os.getpid()
    assert info.username
    assert info.cmdline


def test_inspector_missing_pid():
    assert ProcessInspector().get_process_info(2**30) is None


def test_find_pids_with_open_path(tmp_path):
    target = tmp_path / "secret"
    target.write_text("x")
    with open(target):
        pids = ProcessInspector().find_pids_with_open_path(str(tmp_path))
    assert os.getpid() in pids


def test_snapshot_capture_self(tmp_path):
    from tests.conftest import make_proc

    mgr = SnapshotManager(tmp_path)
    path = mgr.capture(os.getpid(), make_proc(pid=os.getpid()))
    import json

    data = json.loads(path.read_text())
    assert data["aegismimic_version"] == "1.0.0"
    assert "environ" in data and "status" in data


def test_snapshot_no_dir_raises():
    from tests.conftest import make_proc

    with pytest.raises(OSError):
        SnapshotManager(None).capture(os.getpid(), make_proc())


def test_cli_defaults():
    args = aegismimic.parse_args(["--watch", "/tmp/x"])
    assert args.response == "kill"
    assert args.watch[0].name == "x"
    assert args.alert_dedupe_window == 300.0


def test_cli_multi_watch_and_response():
    args = aegismimic.parse_args(
        ["--watch", "/a", "--watch", "/b", "--response", "quarantine"]
    )
    assert len(args.watch) == 2
    assert args.response == "quarantine"


def test_cli_invalid_response():
    with pytest.raises(SystemExit):
        aegismimic.parse_args(["--watch", "/a", "--response", "nuke"])


def test_webhook_display_hides_secret():
    shown = aegismimic._webhook_display(
        "https://hooks.slack.com/services/T000/B000/SECRETTOKEN"
    )
    assert "SECRETTOKEN" not in shown
    assert "hooks.slack.com" in shown


def test_doctor_ok(tmp_path, capsys):
    honey = tmp_path / "honey"
    honey.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text('authorized_rules:\n  - name: s\n    users: ["root"]\n')
    rc = aegismimic.main(
        [
            "doctor",
            "--watch",
            str(honey),
            "--config",
            str(policy),
            "--log-file",
            str(tmp_path / "audit.log"),
        ]
    )
    assert rc == 0
    assert "0 problem(s)" in capsys.readouterr().out


def test_doctor_missing_watch_dir_fails(tmp_path):
    rc = aegismimic.main(
        [
            "doctor",
            "--watch",
            str(tmp_path / "nope"),
            "--config",
            str(tmp_path / "policy.yaml"),
        ]
    )
    assert rc == 1


def test_doctor_bad_policy_fails(tmp_path):
    honey = tmp_path / "honey"
    honey.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text("authorized_rules: [unclosed")
    rc = aegismimic.main(["doctor", "--watch", str(honey), "--config", str(policy)])
    assert rc == 1


def test_check_config_flag(tmp_path):
    honey = tmp_path / "honey"
    honey.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text('authorized_rules:\n  - name: s\n    users: ["root"]\n')
    rc = aegismimic.main(
        [
            "--check-config",
            "--watch",
            str(honey),
            "--config",
            str(policy),
            "--log-file",
            str(tmp_path / "audit.log"),
        ]
    )
    assert rc == 0


def test_main_no_watch_returns_1():
    assert aegismimic.main([]) == 1


def test_setup_demo_realistic(tmp_path):
    aegismimic.setup_demo(tmp_path)
    creds = (tmp_path / "aws_credentials").read_text()
    assert "DECOY" not in creds and "AKIA" in creds
