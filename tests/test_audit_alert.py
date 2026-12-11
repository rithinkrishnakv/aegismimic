import json
from unittest.mock import MagicMock, patch

from audit.event import EventType, SecurityEvent
from audit.logger import AuditLogger
from core.alert import AlertConfig, AlertManager


def make_event(**kw):
    base = dict(
        event_type=EventType.UNAUTHORIZED_ACCESS,
        pid=31337,
        exe="/tmp/malware",
        ppid=1,
        parent_exe="/usr/sbin/cron",
        cmdline=["/tmp/malware", "--exfil"],
        username="www-data",
        trigger_file="aws_credentials",
        violation_reason="No rule authorizes",
    )
    base.update(kw)
    return SecurityEvent(**base)


def test_event_json_roundtrip():
    d = json.loads(make_event().to_json())
    assert d["event_type"] == "UNAUTHORIZED_ACCESS"
    assert d["pid"] == 31337 and d["timestamp"].endswith("Z")


def test_event_details():
    d = json.loads(make_event(details={"response": "kill"}).to_json())
    assert d["details"]["response"] == "kill"


def test_logger_writes_ndjson(tmp_path):
    log = AuditLogger(tmp_path / "audit.log")
    log.record(make_event())
    log.record(make_event(pid=1))
    lines = (tmp_path / "audit.log").read_text().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1])["pid"] == 1


def test_logger_rotation(tmp_path):
    path = tmp_path / "audit.log"
    log = AuditLogger(path, max_bytes=300, backup_count=2)
    for i in range(10):
        log.record(make_event(pid=i))
    assert (tmp_path / "audit.log.1").exists()


def test_logger_rotation_disabled(tmp_path):
    path = tmp_path / "audit.log"
    log = AuditLogger(path, max_bytes=0)
    for i in range(5):
        log.record(make_event(pid=i))
    assert not (tmp_path / "audit.log.1").exists()
    assert len(path.read_text().strip().splitlines()) == 5


def test_alert_disabled_no_send():
    assert AlertManager(AlertConfig()).send_violation(make_event()) is False


def test_alert_config_detection():
    assert AlertConfig("https://hooks.slack.com/services/x").is_slack
    assert AlertConfig("https://discord.com/api/webhooks/1/x").is_discord
    generic = AlertConfig("https://example.com/hook")
    assert generic.enabled and not generic.is_slack and not generic.is_discord


def _capture_payload(url, event=None, **cfg):
    mgr = AlertManager(AlertConfig(url, **cfg))
    captured = {}

    def fake_urlopen(req, timeout=None):
        captured["data"] = json.loads(req.data.decode())
        resp = MagicMock()
        resp.status = 200
        resp.__enter__ = lambda s: resp
        resp.__exit__ = lambda s, *a: False
        return resp

    with patch("core.alert.urllib.request.urlopen", fake_urlopen):
        assert mgr.send_violation(event or make_event()) is True
    return mgr, captured["data"]


def test_slack_payload():
    _, payload = _capture_payload("https://hooks.slack.com/services/x")
    assert "AegisMimic" in payload["text"]


def test_discord_payload():
    _, payload = _capture_payload("https://discord.com/api/webhooks/1/x")
    assert payload["embeds"][0]["fields"]


def test_generic_payload():
    _, payload = _capture_payload("https://example.com/hook")
    assert payload["event_type"] == "UNAUTHORIZED_ACCESS"
    assert payload["exe"] == "/tmp/malware"


def test_alert_dedupe_suppresses_repeat():
    mgr, _ = _capture_payload("https://example.com/hook", dedupe_window_seconds=300)
    with patch("core.alert.urllib.request.urlopen") as mock_open:
        assert mgr.send_violation(make_event()) is False
        mock_open.assert_not_called()
    assert mgr.suppressed_count == 1


def test_alert_dedupe_distinct_events_pass():
    mgr, _ = _capture_payload("https://example.com/hook", dedupe_window_seconds=300)
    with patch("core.alert.urllib.request.urlopen") as mock_open:
        resp = MagicMock(status=200)
        resp.__enter__ = lambda s: resp
        resp.__exit__ = lambda s, *a: False
        mock_open.return_value = resp
        assert mgr.send_violation(make_event(exe="/tmp/other")) is True


def test_alert_dedupe_disabled():
    mgr, _ = _capture_payload("https://example.com/hook", dedupe_window_seconds=0)
    with patch("core.alert.urllib.request.urlopen") as mock_open:
        resp = MagicMock(status=200)
        resp.__enter__ = lambda s: resp
        resp.__exit__ = lambda s, *a: False
        mock_open.return_value = resp
        assert mgr.send_violation(make_event()) is True


def test_alert_network_failure_never_raises():
    import urllib.error

    mgr = AlertManager(AlertConfig("https://example.com/hook", dedupe_window_seconds=0))
    with patch(
        "core.alert.urllib.request.urlopen", side_effect=urllib.error.URLError("down")
    ):
        assert mgr.send_violation(make_event()) is False
