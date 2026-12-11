"""
core/daemon.py — AegisMimic main event loop and response orchestrator.

Pipeline:
    inotify event
        → bounded event queue
        → PID resolver  (retry loop: 5 × 200ms)
        → policy check  (YAML whitelist, AND by default)
        → [forensic snapshot → chameleon swap → response → alert → audit]

Response modes:
    kill       SIGTERM → grace → SIGKILL to the process group (default)
    quarantine SIGSTOP — freezes the process for forensic inspection
               instead of destroying it (resume with SIGCONT)
    alert      detect, snapshot, alert and audit only; never signal

Kill safety: PID 1, the daemon itself, and its ancestor chain are
protected and are never signalled. A process group is only signalled
as a group when it contains no protected PID and is not the daemon's
own group; otherwise only the offending PID is signalled.

The PID resolution problem:
    inotify events carry no PID. We resolve by scanning /proc/*/fd/*
    immediately after each event, with a short retry loop.
"""

import json
import logging
import os
import signal
import stat as stat_module
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from queue import Empty, Full, Queue
from typing import Dict, List, Optional, Set, Union

try:
    import inotify.adapters
    import inotify.constants

    INOTIFY_AVAILABLE = True
except ImportError:
    INOTIFY_AVAILABLE = False

from audit.event import EventType, SecurityEvent
from audit.logger import AuditLogger
from core import __version__
from core.alert import AlertManager
from core.honeypot import HoneypotManager
from core.policy import PolicyEngine
from core.process import ProcessInspector
from core.snapshot import SnapshotManager

log = logging.getLogger("daemon")

_WATCH_FLAGS: int = 0
if INOTIFY_AVAILABLE:
    _WATCH_FLAGS = (
        inotify.constants.IN_OPEN
        | inotify.constants.IN_ACCESS
        | inotify.constants.IN_CLOSE_WRITE
        | inotify.constants.IN_CLOSE_NOWRITE
        | inotify.constants.IN_CREATE
        | inotify.constants.IN_DELETE
        | inotify.constants.IN_MOVED_FROM
        | inotify.constants.IN_MODIFY
    )

_DIV = "─" * 62
RESPONSE_MODES = ("kill", "quarantine", "alert")


def world_writable(path: Path) -> bool:
    """True if ``path`` exists and is writable by everyone."""
    try:
        return bool(path.stat().st_mode & stat_module.S_IWOTH)
    except OSError:
        return False


class AegisDaemon:
    """
    Orchestrates the full AegisMimic response pipeline.

    Thread model:
      · Main thread — inotify event generator (blocking loop)
      · Consumer thread — dequeues events, resolves PIDs, dispatches
      · Alert threads — fire-and-forget webhook POSTs (daemon threads)
      · Stats thread — optional periodic summary / status file
    """

    def __init__(
        self,
        watch_dir: Union[Path, List[Path]],
        policy: PolicyEngine,
        audit: AuditLogger,
        alerts: AlertManager,
        dry_run: bool = False,
        snapshot_dir: Optional[Path] = None,
        reset_after_seconds: float = 300.0,
        response: str = "kill",
        kill_grace_seconds: float = 2.0,
        status_file: Optional[Path] = None,
        stats_interval_seconds: float = 0.0,
        canary_callback_url: Optional[str] = None,
        queue_maxsize: int = 1000,
    ):
        if response not in RESPONSE_MODES:
            raise ValueError(
                f"response must be one of {RESPONSE_MODES}, got {response!r}"
            )
        dirs = [watch_dir] if isinstance(watch_dir, (str, Path)) else list(watch_dir)
        if not dirs:
            raise ValueError("At least one watch directory is required")
        self.watch_dirs: List[Path] = [Path(d) for d in dirs]
        self.watch_dir = self.watch_dirs[0]  # backwards-compatible alias
        self.policy = policy
        self.audit = audit
        self.alerts = alerts
        self.dry_run = dry_run
        self.response = response
        self.kill_grace_seconds = kill_grace_seconds
        self.status_file = Path(status_file) if status_file else None
        self.stats_interval_seconds = stats_interval_seconds
        # Optional canary callback: POSTed on engagement. Off by default;
        # no external call is ever made unless explicitly configured.
        self.canary_callback_url = canary_callback_url
        self._running = False
        self._started_at = time.time()

        self.inspector = ProcessInspector()
        self.honeypots: Dict[Path, HoneypotManager] = {
            d: HoneypotManager(d, reset_after_seconds=reset_after_seconds)
            for d in self.watch_dirs
        }
        self.honeypot = self.honeypots[self.watch_dir]
        self.snapshotter = SnapshotManager(snapshot_dir) if snapshot_dir else None

        self._event_queue: Queue = Queue(maxsize=queue_maxsize)
        self._handled_pids: Dict[int, float] = {}
        self._handled_lock = threading.Lock()

        self._stat_violations = 0
        self._stat_authorized = 0
        self._stat_kills = 0
        self._stat_quarantined = 0
        self._stat_dropped_events = 0

    # ── Public API ───────────────────────────────────────────────────

    def run(self) -> None:
        self._running = True
        self._started_at = time.time()
        log.info(
            "AegisMimic %s online. Shield raised over: %s",
            __version__,
            ", ".join(str(d) for d in self.watch_dirs),
        )
        self.check_tamper()
        self.write_status()
        if self.stats_interval_seconds and self.stats_interval_seconds > 0:
            threading.Thread(
                target=self._stats_loop, name="aegis-stats", daemon=True
            ).start()

        if not INOTIFY_AVAILABLE:
            log.warning("inotify package not found — using polling fallback (500ms).")
            log.warning("Install with: pip install inotify==0.2.10")
            self._run_polling()
            return

        consumer = threading.Thread(
            target=self._process_event_queue, name="aegis-consumer", daemon=True
        )
        consumer.start()
        self._run_inotify()

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        stats = self.stats()
        log.info(
            "Session summary — violations: %d kills: %d quarantined: %d "
            "authorized: %d dropped_events: %d alerts_suppressed: %d",
            stats["violations"],
            stats["kills"],
            stats["quarantined"],
            stats["authorized"],
            stats["dropped_events"],
            stats["alerts_suppressed"],
        )
        try:
            self.audit.record(
                SecurityEvent(
                    event_type=EventType.DAEMON_STOP,
                    pid=os.getpid(),
                    exe="aegismimic",
                    ppid=os.getppid(),
                    parent_exe="",
                    cmdline=[],
                    username="",
                    trigger_file="",
                    dry_run=self.dry_run,
                    details={"stats": stats, "version": __version__},
                )
            )
        except Exception as exc:  # never let shutdown bookkeeping crash exit
            log.warning("Could not record DAEMON_STOP event: %s", exc)
        self.write_status()

    def stats(self) -> Dict[str, object]:
        return {
            "version": __version__,
            "uptime_seconds": round(time.time() - self._started_at, 1),
            "watch_dirs": [str(d) for d in self.watch_dirs],
            "response": self.response,
            "dry_run": self.dry_run,
            "violations": self._stat_violations,
            "authorized": self._stat_authorized,
            "kills": self._stat_kills,
            "quarantined": self._stat_quarantined,
            "dropped_events": self._stat_dropped_events,
            "alerts_suppressed": getattr(self.alerts, "suppressed_count", 0),
            "honeypot_states": {
                str(d): h.state.name for d, h in self.honeypots.items()
            },
        }

    def write_status(self) -> None:
        if not self.status_file:
            return
        try:
            self.status_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.status_file.with_suffix(self.status_file.suffix + ".tmp")
            tmp.write_text(json.dumps(self.stats(), indent=2), encoding="utf-8")
            tmp.replace(self.status_file)
        except OSError as exc:
            log.warning("Could not write status file %s: %s", self.status_file, exc)

    def check_tamper(self) -> List[str]:
        """Warn if watch dirs / policy / audit log are world-writable."""
        warnings: List[str] = []
        targets = list(self.watch_dirs)
        policy_path = getattr(self.policy, "config_path", None)
        if policy_path:
            targets.append(Path(policy_path))
        log_path = getattr(self.audit, "log_path", None)
        if log_path:
            targets.append(Path(log_path).parent)
        for target in targets:
            if world_writable(target):
                msg = (
                    f"{target} is world-writable — an attacker could tamper "
                    "with the trap, policy, or audit trail. chmod o-w it."
                )
                warnings.append(msg)
                log.warning("Tamper check: %s", msg)
        return warnings

    def _stats_loop(self) -> None:
        while self._running:
            time.sleep(self.stats_interval_seconds)
            if not self._running:
                break
            s = self.stats()
            log.info(
                "Stats — violations: %s kills: %s quarantined: %s "
                "authorized: %s dropped: %s",
                s["violations"],
                s["kills"],
                s["quarantined"],
                s["authorized"],
                s["dropped_events"],
            )
            self.write_status()

    # ── Watchers ─────────────────────────────────────────────────────

    def _run_inotify(self) -> None:
        i = inotify.adapters.Inotify()
        for d in self.watch_dirs:
            i.add_watch(str(d), mask=_WATCH_FLAGS)
        log.info("[*] inotify watch armed on %d directorie(s).", len(self.watch_dirs))
        for event in i.event_gen(yield_nones=False):
            if not self._running:
                break
            (_, type_names, path, filename) = event
            log.debug("inotify │ %s → %s", type_names, filename or "<dir>")
            try:
                self._event_queue.put_nowait(
                    (time.monotonic(), path, filename, type_names)
                )
            except Full:
                self._stat_dropped_events += 1
                log.warning(
                    "Event queue full — dropping event on %s (total dropped: %d)",
                    filename or path,
                    self._stat_dropped_events,
                )

    def _run_polling(self) -> None:
        log.info("[*] Polling mode active.")
        while self._running:
            for d in self.watch_dirs:
                pids = self.inspector.find_pids_with_open_path(str(d))
                for pid in pids:
                    self._handle_accessor(
                        pid, trigger_file="<poll-detected>", watch_dir=d
                    )
            time.sleep(0.5)

    def _honeypot_for(self, path: str) -> HoneypotManager:
        resolved = os.path.realpath(path)
        for d, manager in self.honeypots.items():
            if resolved == os.path.realpath(str(d)) or resolved.startswith(
                os.path.realpath(str(d)) + os.sep
            ):
                return manager
        return self.honeypot

    # ── Event consumer ───────────────────────────────────────────────

    def _process_event_queue(self) -> None:
        while self._running:
            try:
                _, path, filename, _ = self._event_queue.get(timeout=1.0)
            except Empty:
                continue

            pids: List[int] = []
            for attempt in range(5):
                pids = self.inspector.find_pids_with_open_path(path)
                if pids:
                    if attempt > 0:
                        log.debug("PID resolved on retry %d/5", attempt + 1)
                    break
                time.sleep(0.2)

            if not pids:
                pids = self.inspector.find_recent_accessors(path, window_seconds=5.0)

            if not pids:
                log.debug(
                    "Event on '%s' — accessor exited before /proc scan "
                    "(transient access)",
                    filename or "<dir>",
                )
                continue

            watch_dir = Path(path)
            for pid in pids:
                self._handle_accessor(
                    pid, trigger_file=filename or "<dir>", watch_dir=watch_dir
                )

    # ── Core response logic ──────────────────────────────────────────

    def _already_handled(self, pid: int) -> bool:
        now = time.monotonic()
        with self._handled_lock:
            # Prune entries older than an hour; cap total size. PID reuse
            # after pruning is handled naturally by re-evaluation.
            stale = [p for p, t in self._handled_pids.items() if now - t > 3600]
            for p in stale:
                del self._handled_pids[p]
            if len(self._handled_pids) > 10000:
                oldest = sorted(self._handled_pids.items(), key=lambda kv: kv[1])
                for p, _ in oldest[: len(oldest) - 10000]:
                    del self._handled_pids[p]
            return pid in self._handled_pids

    def _mark_handled(self, pid: int) -> None:
        with self._handled_lock:
            self._handled_pids[pid] = time.monotonic()

    def _handle_accessor(
        self, pid: int, trigger_file: str, watch_dir: Optional[Path] = None
    ) -> None:
        if pid == os.getpid():
            return  # never act on ourselves
        if self._already_handled(pid):
            return

        proc = self.inspector.get_process_info(pid)
        if not proc:
            log.debug("PID %d vanished before inspection.", pid)
            return

        verdict = self.policy.evaluate(proc)
        if verdict.authorized:
            self._stat_authorized += 1
            log.debug(
                "[ALLOW] %s (PID %d, user=%s) — matched rule: '%s'",
                proc.exe,
                pid,
                proc.username,
                verdict.matched_rule,
            )
            return

        self._stat_violations += 1
        log.warning("\n  %s", _DIV)
        log.warning(
            "  [!] AegisMimic │ UNAUTHORIZED ACCESS — violation #%d",
            self._stat_violations,
        )
        log.warning("  %s", _DIV)
        log.warning("  Process   │ %s", proc.exe)
        log.warning(
            "  PID       │ %d  (parent: %s, PPID %d)",
            pid,
            proc.parent_exe or "unknown",
            proc.ppid,
        )
        log.warning("  User      │ %s", proc.username)
        log.warning("  Command   │ %s", " ".join(proc.cmdline[:8]))
        log.warning("  Trigger   │ %s", trigger_file)
        log.warning("  Open FDs  │ %d", proc.open_fd_count)
        log.warning("  Reason    │ %s", verdict.reason)
        log.warning("  %s\n", _DIV)

        event = SecurityEvent(
            event_type=EventType.UNAUTHORIZED_ACCESS,
            pid=pid,
            exe=proc.exe,
            ppid=proc.ppid,
            parent_exe=proc.parent_exe,
            cmdline=proc.cmdline,
            username=proc.username,
            trigger_file=trigger_file,
            violation_reason=verdict.reason,
            dry_run=self.dry_run,
            details={
                "response": self.response,
                "watch_dir": str(watch_dir or self.watch_dir),
            },
        )
        self.audit.record(event)
        threading.Thread(
            target=self.alerts.send_violation,
            args=(event,),
            name=f"aegis-alert-{pid}",
            daemon=True,
        ).start()

        if self.dry_run:
            self._mark_handled(pid)
            log.info(
                "  [DRY RUN] Detected PID %d (%s). Would have: snapshot → "
                "honeypot → %s.",
                pid,
                proc.exe,
                self.response,
            )
            self.write_status()
            return

        if self.snapshotter:
            try:
                snap_path = self.snapshotter.capture(pid, proc)
                log.info("  [*] Snapshot saved: %s", snap_path)
            except Exception as exc:
                log.warning("  [!] Snapshot failed: %s", exc)

        honeypot = (
            self.honeypots.get(Path(watch_dir))
            if watch_dir is not None
            else self.honeypot
        ) or self._honeypot_for(str(watch_dir or self.watch_dir))
        try:
            honeypot.activate_honeypot_state(accessed_file=trigger_file)
            log.info("  [*] Chameleon active — directory shifted to ENGAGED state.")
            self._fire_canary_callback(honeypot, trigger_file)
        except Exception as exc:
            log.error("  [!] Honeypot swap failed: %s", exc)

        if self.response == "alert":
            log.warning(
                "  [!] Alert-only mode: PID %d (%s) left running.", pid, proc.exe
            )
            self._mark_handled(pid)
            self.write_status()
            return

        self._mark_handled(pid)
        acted = self._terminate_process_group(pid, response=self.response)
        if acted and self.response == "kill":
            self._stat_kills += 1
            log.warning(
                "  [!] AegisMimic │ Target eliminated. %s PID %d — terminated. "
                "(Total kills: %d)",
                proc.exe,
                pid,
                self._stat_kills,
            )
        elif acted and self.response == "quarantine":
            self._stat_quarantined += 1
            log.warning(
                "  [!] AegisMimic │ Target quarantined (SIGSTOP). %s PID %d "
                "frozen for forensics; resume with: kill -CONT %d",
                proc.exe,
                pid,
                pid,
            )
        elif not acted:
            log.error(
                "  [!] Response '%s' failed or was refused for PID %d.",
                self.response,
                pid,
            )
        self.write_status()

    def _fire_canary_callback(
        self, honeypot: HoneypotManager, trigger_file: str
    ) -> None:
        if not self.canary_callback_url:
            return
        payload = {
            "source": "AegisMimic",
            "event_type": "HONEYPOT_ENGAGED",
            "canary": honeypot.get_canary(),
            "deployment": honeypot.deployment_token[:12],
            "trigger_file": trigger_file,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        def _post() -> None:
            try:
                assert self.canary_callback_url is not None
                req = urllib.request.Request(
                    self.canary_callback_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    log.debug("Canary callback delivered: HTTP %s", resp.status)
            except (urllib.error.URLError, OSError) as exc:
                log.warning("Canary callback failed: %s", exc)

        threading.Thread(target=_post, name="aegis-canary", daemon=True).start()

    # ── Kill safety ──────────────────────────────────────────────────

    def protected_pids(self) -> Set[int]:
        """PIDs that must never be signalled: init, self, ancestor chain."""
        protected: Set[int] = {0, 1, os.getpid()}
        pid = os.getppid()
        seen: Set[int] = set()
        while pid and pid > 1 and pid not in seen:
            protected.add(pid)
            seen.add(pid)
            try:
                pid, _ = self.inspector._read_stat(pid)
            except Exception:
                break
        return protected

    def _group_members(self, pgid: int) -> Set[int]:
        members: Set[int] = set()
        try:
            entries = os.listdir("/proc")
        except OSError:
            return members
        for entry in entries:
            if not entry.isdigit():
                continue
            try:
                raw = Path(f"/proc/{entry}/stat").read_text()
                fields = raw[raw.rfind(")") + 2 :].split()
                if len(fields) > 2 and int(fields[2]) == pgid:
                    members.add(int(entry))
            except (OSError, ValueError):
                continue
        return members

    def _terminate_process_group(self, pid: int, response: str = "kill") -> bool:
        """
        Signal the offender, preferring its whole process group so forked
        children cannot survive — but only when that is provably safe:

        · Protected PIDs (init, daemon, ancestors) are never signalled.
        · The group is signalled only if it is not the daemon's own group,
          not group 0/1, and contains no protected PID.
        · Otherwise only the single offending PID is signalled.

        kill:       SIGTERM → grace → SIGKILL (if still alive)
        quarantine: SIGSTOP (freeze; preserves forensic state)
        """
        if pid in self.protected_pids():
            log.error(
                "Refusing to signal protected PID %d (init/daemon/ancestor).", pid
            )
            return False

        try:
            pgid: Optional[int] = os.getpgid(pid)
        except (ProcessLookupError, OSError):
            pgid = None

        use_group = False
        if pgid and pgid > 1 and pgid != os.getpgrp():
            members = self._group_members(pgid)
            if members & self.protected_pids():
                log.warning(
                    "Process group %d contains protected PID(s) %s — "
                    "signalling PID %d only.",
                    pgid,
                    sorted(members & self.protected_pids()),
                    pid,
                )
            else:
                use_group = True

        def _signal(sig: int) -> None:
            if use_group and pgid is not None:
                os.killpg(pgid, sig)
            else:
                os.kill(pid, sig)

        try:
            if response == "quarantine":
                _signal(signal.SIGSTOP)
                return True

            _signal(signal.SIGTERM)
            if self.kill_grace_seconds > 0:
                time.sleep(self.kill_grace_seconds)
            try:
                os.kill(pid, 0)  # existence check
            except ProcessLookupError:
                return True  # died on SIGTERM
            except PermissionError:
                pass  # alive but not ours to probe; SIGKILL will report
            _signal(signal.SIGKILL)
            return True

        except ProcessLookupError:
            return False
        except PermissionError:
            log.error(
                "Permission denied — cannot signal PID %d. "
                "Run AegisMimic as root for full response capability.",
                pid,
            )
            return False
