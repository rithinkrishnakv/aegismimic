import re

from core.honeypot import (
    HoneypotManager,
    HoneypotState,
    build_engaged_additions,
    build_normal_decoys,
)

MARKERS = ("DECOY", "YOUR_", "REPLACEME", "NOT_REAL", "NOT A REAL")


def test_decoys_have_no_markers():
    for content in list(build_normal_decoys("a" * 32).values()) + list(
        build_engaged_additions("a" * 32).values()
    ):
        for marker in MARKERS:
            assert marker not in content


def test_aws_key_format():
    creds = build_normal_decoys("b" * 32)["aws_credentials"]
    assert re.search(r"aws_access_key_id = AKIA[A-Z0-9]{16}", creds)
    secret = re.search(r"aws_secret_access_key = (\S+)", creds).group(1)
    assert len(secret) == 40


def test_decoys_unique_per_deployment():
    a = build_normal_decoys("a" * 32)
    b = build_normal_decoys("b" * 32)
    assert a["aws_credentials"] != b["aws_credentials"]
    assert a["id_rsa"] != b["id_rsa"]


def test_stripe_key_format():
    import json

    data = json.loads(build_engaged_additions("c" * 32)["stripe_keys.json"])
    assert data["live_secret_key"].startswith("sk_live_51")
    assert len(data["live_secret_key"]) > 30


def test_manager_writes_normal_decoys(tmp_path):
    HoneypotManager(tmp_path)
    assert (tmp_path / "id_rsa").exists()
    assert (tmp_path / "aws_credentials").exists()


def test_engage_and_reset(tmp_path):
    h = HoneypotManager(tmp_path, reset_after_seconds=60)
    assert h.state == HoneypotState.NORMAL
    h.activate_honeypot_state(accessed_file="id_rsa")
    assert h.state == HoneypotState.ENGAGED
    assert (tmp_path / "master.key").exists()
    assert (tmp_path / ".session_token").exists()
    assert h.get_canary()
    h.reset_to_normal()
    assert h.state == HoneypotState.NORMAL
    assert not (tmp_path / "master.key").exists()
    assert not (tmp_path / ".session_token").exists()
    assert h.get_canary() is None


def test_engage_idempotent_keeps_canary(tmp_path):
    h = HoneypotManager(tmp_path, reset_after_seconds=60)
    h.activate_honeypot_state()
    first = h.get_canary()
    h.activate_honeypot_state()
    assert h.get_canary() == first
    h.reset_to_normal()


def test_access_log_recorded(tmp_path):
    h = HoneypotManager(tmp_path, reset_after_seconds=60)
    h.activate_honeypot_state(accessed_file="aws_credentials")
    log = h.get_access_log()
    assert log and log[-1]["file"] == "aws_credentials"
    h.reset_to_normal()


def test_existing_files_not_overwritten(tmp_path):
    (tmp_path / "id_rsa").write_text("operator-placed")
    HoneypotManager(tmp_path)
    assert (tmp_path / "id_rsa").read_text() == "operator-placed"
