"""
audit/logger.py — Thread-safe NDJSON audit log writer.

One JSON object per line. Compatible with:
  · jq   : jq '.' audit/aegismimic.log
  · grep  : grep UNAUTHORIZED audit/aegismimic.log
  · SIEM  : direct ingest as log stream
"""

import logging
import threading
from pathlib import Path

from audit.event import SecurityEvent

log = logging.getLogger("audit")


class AuditLogger:
    """Appends SecurityEvents as NDJSON to a log file."""

    def __init__(
        self,
        log_path: Path,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
    ):
        """
        ``max_bytes``/``backup_count``: size-based rotation
        (audit.log -> audit.log.1 -> ...). Set max_bytes=0 to disable
        rotation (e.g. when logrotate or journald manages retention).
        """
        self.log_path = Path(log_path)
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        log.info("Audit log: %s", self.log_path)

    def _rotate_if_needed(self, incoming_bytes: int) -> None:
        if not self.max_bytes or self.backup_count < 1:
            return
        try:
            size = self.log_path.stat().st_size
        except OSError:
            return
        if size + incoming_bytes < self.max_bytes:
            return
        for i in range(self.backup_count - 1, 0, -1):
            src = self.log_path.with_name(f"{self.log_path.name}.{i}")
            dst = self.log_path.with_name(f"{self.log_path.name}.{i + 1}")
            try:
                if src.exists():
                    src.replace(dst)
            except OSError as exc:
                log.warning("Audit log rotation failed: %s", exc)
                return
        try:
            self.log_path.replace(self.log_path.with_name(f"{self.log_path.name}.1"))
        except OSError as exc:
            log.warning("Audit log rotation failed: %s", exc)

    def record(self, event: SecurityEvent) -> None:
        line = event.to_json()
        with self._lock:
            self._rotate_if_needed(len(line) + 1)
            try:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError as exc:
                log.error(f"Failed to write audit event: {exc}")
