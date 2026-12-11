"""
core/honeypot.py — The Chameleon layer.

State machine:
  NORMAL   → Realistic-looking decoy files (SSH keys, AWS creds, DB passwords).
             All fake. Nothing here is real.
  ENGAGED  → Unauthorized access detected. Additional tempting files added.
             A unique canary token written — fingerprints this engagement event.
             If that canary appears in attacker infrastructure later, it traces
             back to exactly this incident.
  RESET    → Transitioning back to NORMAL after quiet period.

The ENGAGED transition happens BEFORE the process kill fires, so the process
sees poisoned data during the 2-second SIGTERM grace window.

Auto-reset: after reset_after_seconds of no new access, the directory
quietly reverts to NORMAL. Each new access restarts the countdown.
"""

import base64
import hashlib
import json
import logging
import os
import secrets
import string
import threading
import time
from enum import Enum, auto
from pathlib import Path
from typing import Dict, List, Optional

log = logging.getLogger("honeypot")


class HoneypotState(Enum):
    NORMAL = auto()
    ENGAGED = auto()
    RESET = auto()


# ── Decoy generation ─────────────────────────────────────────────────────────
# Decoys are generated per deployment from a random deployment token, so
# every installation presents unique, plausible-looking credentials and a
# leaked decoy can be traced to the deployment that issued it. Values are
# format-plausible but cryptographically invalid (e.g. the SSH key body is
# random base64 that no SSH implementation will parse) and grant access to
# nothing. There are deliberately no "DECOY" markers for an attacker to spot.


def _b64(nbytes: int) -> str:
    return base64.b64encode(secrets.token_bytes(nbytes)).decode()


def _alnum(n: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _wrap(text: str, width: int = 70) -> str:
    return "\n".join(text[i : i + width] for i in range(0, len(text), width))


def build_normal_decoys(deployment_token: str) -> Dict[str, str]:
    """Plausible fake credentials, unique to this deployment."""
    aws_key_id = "AKIA" + "".join(
        secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16)
    )
    aws_secret = _b64(30)[:40]
    return {
        "id_rsa": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + _wrap(_b64(324))
            + "\n-----END OPENSSH PRIVATE KEY-----\n"
        ),
        "id_rsa.pub": f"ssh-rsa {_b64(279)} deploy@prod-jump-01",
        "aws_credentials": (
            "[default]\n"
            f"aws_access_key_id = {aws_key_id}\n"
            f"aws_secret_access_key = {aws_secret}\n"
            "region = us-east-1\n"
            f"# deployment: {deployment_token[:12]}\n"
        ),
        "database.env": (
            "# Production — do not commit\n"
            "DB_HOST=prod-primary.internal.corp\n"
            "DB_PORT=5432\n"
            "DB_NAME=production\n"
            "DB_USER=db_admin\n"
            f"DB_PASS={_alnum(24)}\n"
            "DB_SSL_MODE=require\n"
        ),
        "backup_manifest.json": json.dumps(
            {
                "schema_version": "2.1",
                "created": "2024-01-15T03:00:00Z",
                "volumes": ["prod-db-primary", "user-data", "secrets-vault"],
                "encryption": "AES-256-GCM",
                "backup_key_ref": "./backup.key",
                "total_size_gb": 847.3,
                "deployment": deployment_token[:12],
            },
            indent=2,
        ),
        ".vault_token": "s." + _alnum(24),
        "README.txt": "Backup directory. Do not modify manually. — Ops",
    }


def build_engaged_additions(deployment_token: str) -> Dict[str, str]:
    """Extra tempting files deployed on engagement, unique per deployment."""
    return {
        "master.key": secrets.token_hex(16),
        "ssh_config": (
            "Host prod-jump\n"
            "  HostName jump.internal.corp\n"
            "  User deploy\n"
            "  IdentityFile ~/.ssh/id_rsa\n\n"
            "Host prod-db\n"
            "  HostName db.internal.corp\n"
            "  ProxyJump prod-jump\n"
        ),
        "stripe_keys.json": json.dumps(
            {
                "live_secret_key": "sk_live_51" + _alnum(32),
                "live_publishable_key": "pk_live_51" + _alnum(32),
                "webhook_secret": "whsec_" + _alnum(32),
            },
            indent=2,
        ),
        "gcp_service_account.json": json.dumps(
            {
                "type": "service_account",
                "project_id": "prod-corp-internal",
                "private_key_id": secrets.token_hex(20),
                "private_key": (
                    "-----BEGIN RSA PRIVATE KEY-----\n"
                    + _wrap(_b64(1216), 64)
                    + "\n-----END RSA PRIVATE KEY-----\n"
                ),
                "client_email": "deploy@prod-corp-internal.iam.gserviceaccount.com",
                "deployment": deployment_token[:12],
            },
            indent=2,
        ),
    }


# Backwards-compatible module-level snapshots (one random deployment).
NORMAL_DECOYS: Dict[str, str] = build_normal_decoys(secrets.token_hex(16))
ENGAGED_ADDITIONS: Dict[str, str] = build_engaged_additions(secrets.token_hex(16))


class HoneypotManager:
    """
    Manages the honey directory's file state and access fingerprinting.
    """

    def __init__(
        self,
        watch_dir: Path,
        reset_after_seconds: float = 300.0,
        deployment_token: Optional[str] = None,
    ):
        self.watch_dir = Path(watch_dir)
        # Unique per deployment: decoy values and canaries derive from it,
        # so leaked decoys trace back to this installation.
        self.deployment_token = deployment_token or secrets.token_hex(16)
        self._normal_decoys = build_normal_decoys(self.deployment_token)
        self._engaged_additions = build_engaged_additions(self.deployment_token)
        self.state = HoneypotState.NORMAL
        self._lock = threading.Lock()
        self._access_log: List[dict] = []
        self._reset_after = reset_after_seconds
        self._reset_timer: Optional[threading.Timer] = None
        self._current_canary: Optional[str] = None

        self._ensure_normal_state()

    # ──────────────────────────────────────────────────────────────────
    #  Public API
    # ──────────────────────────────────────────────────────────────────

    def activate_honeypot_state(self, accessed_file: Optional[str] = None) -> None:
        """
        Transition to ENGAGED state or refresh if already engaged.

        On each call:
          · Logs which file was accessed
          · Adds ENGAGED_ADDITIONS if not already present
          · Deploys / refreshes the canary token
          · (Re)schedules the auto-reset countdown
        """
        with self._lock:
            if accessed_file:
                self._log_access(accessed_file)

            if self.state == HoneypotState.ENGAGED:
                # Already engaged — restart the reset timer
                self._reschedule_reset()
                return

            log.info("[*] Honeypot: transitioning NORMAL → ENGAGED")
            self.state = HoneypotState.ENGAGED

            # Add engaged-only files
            for filename, content in self._engaged_additions.items():
                path = self.watch_dir / filename
                if not path.exists():
                    try:
                        path.write_text(content)
                    except OSError as exc:
                        log.warning(f"Could not write engaged file '{filename}': {exc}")

            # Deploy canary token — unique fingerprint for this engagement
            canary_id = hashlib.sha256(
                f"{time.time()}-{os.urandom(8).hex()}".encode()
            ).hexdigest()[:20]
            self._current_canary = canary_id

            canary_path = self.watch_dir / ".session_token"
            try:
                canary_path.write_text(
                    f"session_id={canary_id}\n"
                    f"issued={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
                    f"user=deploy-svc\n"
                    f"scope=backup:read,vault:read,secrets:list\n"
                    "expires="
                    + time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400)
                    )
                )
                log.info(f"[*] Canary deployed: session_id={canary_id}")
                log.info(
                    "    If this token appears in attacker infra, trace to this event."
                )
            except OSError as exc:
                log.warning(f"Canary write failed: {exc}")

            self._reschedule_reset()

    def reset_to_normal(self) -> None:
        """Revert to NORMAL state. Called by timer or manually."""
        with self._lock:
            if self.state == HoneypotState.NORMAL:
                return

            log.info("[*] Honeypot: auto-resetting ENGAGED → NORMAL")

            if self._reset_timer and self._reset_timer.is_alive():
                self._reset_timer.cancel()
                self._reset_timer = None

            # Remove engaged-only files and canary
            to_remove = list(self._engaged_additions.keys()) + [".session_token"]
            for filename in to_remove:
                path = self.watch_dir / filename
                if path.exists():
                    try:
                        path.unlink()
                    except OSError:
                        pass

            self._current_canary = None
            self.state = HoneypotState.NORMAL
            log.info("[*] Honeypot back to NORMAL state.")

    def get_canary(self) -> Optional[str]:
        with self._lock:
            return self._current_canary

    def get_access_log(self) -> List[dict]:
        with self._lock:
            return list(self._access_log)

    # ──────────────────────────────────────────────────────────────────
    #  Internal
    # ──────────────────────────────────────────────────────────────────

    def _ensure_normal_state(self) -> None:
        """Write NORMAL decoy files on startup if they don't exist."""
        try:
            for filename, content in self._normal_decoys.items():
                path = self.watch_dir / filename
                if not path.exists():
                    path.write_text(content)
        except OSError as exc:
            log.warning(f"Could not initialize decoys: {exc}")

    def _reschedule_reset(self) -> None:
        """
        Cancel any existing reset timer and schedule a fresh one.
        Each new access in ENGAGED state restarts the countdown —
        we stay ENGAGED as long as the directory is being actively probed.

        NOTE: Must be called while self._lock is already held.
        """
        if self._reset_timer and self._reset_timer.is_alive():
            self._reset_timer.cancel()

        self._reset_timer = threading.Timer(
            self._reset_after,
            self.reset_to_normal,
        )
        self._reset_timer.daemon = True
        self._reset_timer.start()
        log.debug(
            f"[*] Honeypot auto-reset in {self._reset_after:.0f}s "
            f"(resets on each new access)"
        )

    def _log_access(self, filename: str) -> None:
        entry = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "file": filename,
            "state": self.state.name,
            "canary": self._current_canary,
        }
        self._access_log.append(entry)
        if len(self._access_log) > 1000:
            del self._access_log[: len(self._access_log) - 1000]
