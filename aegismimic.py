#!/usr/bin/env python3
"""
AegisMimic
==========
Author: Rimu
"I Don't Want To Get Hacked, So I'll Max Out My Camouflage!"

A honey directory engine for Linux:
  · inotify-driven file access detection (kernel-level, zero polling)
  · /proc-based PID resolution with retry logic
  · Dynamic directory deception (Chameleon layer) with per-deployment
    decoy credentials and canary tokens
  · Response modes: kill (process group), quarantine (SIGSTOP freeze),
    or alert-only — with protected-PID safety checks
  · Forensic /proc snapshots captured before response
  · Slack / Discord / generic webhook alerting with deduplication
  · NDJSON structured audit logs with rotation

Deployment:
  Production  → sudo aegismimic --watch /secure/keys
  As service  → sudo ./install.sh && systemctl start aegismimic
  Testing     → sudo aegismimic --demo --dry-run
  Self-test   → aegismimic doctor --watch /secure/keys

Usage:
    sudo aegismimic --demo --dry-run
    sudo aegismimic --watch /secure/keys --watch /srv/secrets
    sudo aegismimic --watch /secure/backup --response quarantine
"""

import argparse
import logging
import os
import secrets
import signal
import sys
from pathlib import Path
from typing import List, Optional, Sequence
from urllib.parse import urlparse

from audit.logger import AuditLogger
from core import __version__
from core.alert import AlertConfig, AlertManager
from core.daemon import INOTIFY_AVAILABLE, RESPONSE_MODES, AegisDaemon, world_writable
from core.honeypot import build_normal_decoys
from core.policy import PolicyConfigError, PolicyEngine

__all__ = ["__version__", "main", "parse_args", "setup_demo", "run_doctor"]

BANNER = r"""
    _   ___ ___ ___ ___ __  __ ___ __  __ ___ ___
   /_\ | __/ __|_ _/ __|  \/  |_ _|  \/  |_ _/ __|
  / _ \| _| (_ || |\__ \ |\/| || || |\/| || | (__
 /_/ \_\___\___|___|___/_|  |_|___|_|  |_|___\___|

  "I Don't Want To Get Hacked, So I'll Max Out My Camouflage!"
  ─────────────────────────────────────────────────────────────
  Honey Directory Engine  ·  Active Deception  ·  Process Termination
"""


def _add_common(parser: argparse.ArgumentParser) -> None:
    watch = parser.add_argument_group("watch target")
    watch.add_argument(
        "--watch",
        type=Path,
        action="append",
        default=None,
        metavar="DIR",
        help="Directory to monitor (repeat for multiple honey directories)",
    )
    watch.add_argument(
        "--demo",
        action="store_true",
        help="Auto-create demo trap at /tmp/aegis_demo and watch it",
    )
    pol = parser.add_argument_group("policy")
    pol.add_argument(
        "--config",
        type=Path,
        default=Path("config/policy.yaml"),
        metavar="FILE",
        help="Policy YAML (default: config/policy.yaml)",
    )


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="aegismimic",
        description="AegisMimic — Honey Directory Engine with Active Deception",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  sudo aegismimic --demo --dry-run
  sudo aegismimic --watch /home/user/keys --config config/policy.yaml
  sudo aegismimic --watch /secure/keys --watch /srv/secrets --response quarantine
  aegismimic doctor --watch /secure/keys --config config/policy.yaml
        """,
    )
    parser.add_argument(
        "--version", action="version", version=f"aegismimic {__version__}"
    )
    _add_common(parser)

    resp = parser.add_argument_group("response")
    resp.add_argument(
        "--response",
        choices=RESPONSE_MODES,
        default="kill",
        help="kill: SIGTERM→SIGKILL process group (default); "
        "quarantine: SIGSTOP freeze for forensics; "
        "alert: detect and alert only, never signal",
    )
    resp.add_argument(
        "--dry-run",
        action="store_true",
        help="Detect and log violations — do NOT signal or swap files",
    )
    resp.add_argument(
        "--reset-after",
        type=float,
        default=300.0,
        metavar="SECS",
        help="Auto-reset honeypot to NORMAL after N quiet seconds (default: 300)",
    )
    resp.add_argument(
        "--snapshot-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="Save forensic /proc snapshots here before each response",
    )

    alert = parser.add_argument_group("alerting")
    alert.add_argument(
        "--webhook",
        type=str,
        default=None,
        metavar="URL",
        help="Slack / Discord / generic HTTP webhook for real-time alerts",
    )
    alert.add_argument(
        "--alert-dedupe-window",
        type=float,
        default=300.0,
        metavar="SECS",
        help="Suppress repeat alerts for same exe+user+file within N "
        "seconds (default: 300; 0 disables)",
    )
    alert.add_argument(
        "--canary-callback",
        type=str,
        default=None,
        metavar="URL",
        help="Optional URL POSTed when a honeypot engages, with the canary "
        "token. Off by default; no external call unless configured.",
    )

    out = parser.add_argument_group("output")
    out.add_argument(
        "--log-file",
        type=Path,
        default=Path("audit/aegismimic.log"),
        metavar="FILE",
        help="NDJSON audit log (default: audit/aegismimic.log)",
    )
    out.add_argument(
        "--log-max-bytes",
        type=int,
        default=10 * 1024 * 1024,
        metavar="BYTES",
        help="Rotate audit log at this size (default: 10485760; 0 disables)",
    )
    out.add_argument(
        "--status-file",
        type=Path,
        default=None,
        metavar="FILE",
        help="Write JSON status/metrics to this file on change and shutdown",
    )
    out.add_argument(
        "--stats-interval",
        type=float,
        default=0.0,
        metavar="SECS",
        help="Log a stats summary every N seconds (default: off)",
    )
    out.add_argument(
        "--check-config",
        action="store_true",
        help="Validate config, permissions and watch dirs, then exit "
        "(same as the doctor subcommand)",
    )
    out.add_argument(
        "-v", "--verbose", action="store_true", help="Enable debug-level output"
    )
    return parser.parse_args(argv)


def parse_doctor_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="aegismimic doctor",
        description="Validate AegisMimic configuration and environment",
    )
    _add_common(parser)
    parser.add_argument("--log-file", type=Path, default=Path("audit/aegismimic.log"))
    parser.add_argument("--webhook", type=str, default=None, metavar="URL")
    return parser.parse_args(argv)


def setup_demo(watch_dir: Path) -> None:
    """Populate a convincing honey directory for testing."""
    watch_dir = Path(watch_dir)
    watch_dir.mkdir(parents=True, exist_ok=True)
    for name, content in build_normal_decoys(secrets.token_hex(16)).items():
        (watch_dir / name).write_text(content)
    print(f"  [*] Demo trap armed at: {watch_dir}")
    print("  [*] Access any file inside to trigger AegisMimic.\n")


def _webhook_display(url: str) -> str:
    """Host-only webhook display — never print the secret path."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}/…"


def run_doctor(args: argparse.Namespace) -> int:
    """Self-test: policy, watch dirs, permissions, inotify, privileges."""
    problems: List[str] = []
    warnings: List[str] = []

    def ok(msg: str) -> None:
        print(f"  [ok]   {msg}")

    def warn(msg: str) -> None:
        warnings.append(msg)
        print(f"  [warn] {msg}")

    def bad(msg: str) -> None:
        problems.append(msg)
        print(f"  [FAIL] {msg}")

    print(f"AegisMimic doctor — version {__version__}")

    if INOTIFY_AVAILABLE:
        ok("inotify backend available")
    else:
        warn(
            "inotify package missing — polling fallback will be used "
            "(pip install inotify==0.2.10)"
        )

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        ok("running as root (full /proc + signal capability)")
    else:
        warn(
            "not running as root — /proc visibility and kill capability "
            "will be limited; production use needs root"
        )

    try:
        policy = PolicyEngine(args.config)
        if policy.deny_all:
            warn(
                f"policy file {args.config} not found — DENY-ALL mode "
                "(every accessor flagged)"
            )
        elif not policy.rules:
            warn(f"policy {args.config} has no rules — every accessor flagged")
        else:
            ok(f"policy {args.config}: {len(policy.rules)} rule(s) valid")
            for rule in policy.rules:
                if not rule.require_all:
                    warn(f"rule '{rule.name}' uses OR logic (require_all: false)")
    except PolicyConfigError as exc:
        bad(str(exc))

    if world_writable(Path(args.config)):
        warn(f"policy file {args.config} is world-writable")

    watch_dirs: List[Path] = list(args.watch or [])
    if getattr(args, "demo", False):
        watch_dirs.append(Path("/tmp/aegis_demo"))
    if not watch_dirs:
        warn("no --watch directory given (daemon requires one, or --demo)")
    for d in watch_dirs:
        if not d.exists():
            bad(f"watch directory does not exist: {d}")
        elif not d.is_dir():
            bad(f"watch path is not a directory: {d}")
        else:
            ok(f"watch directory exists: {d}")
            if world_writable(d):
                warn(f"watch directory {d} is world-writable — tamper risk")
            if not os.access(d, os.R_OK | os.W_OK):
                warn(f"watch directory {d} is not readable+writable by this user")

    log_parent = Path(args.log_file).parent
    if world_writable(log_parent):
        warn(f"audit log directory {log_parent} is world-writable")

    webhook = getattr(args, "webhook", None)
    if webhook:
        parsed = urlparse(webhook)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            ok(f"webhook URL well-formed ({_webhook_display(webhook)})")
        else:
            bad("webhook URL is not a valid http(s) URL")

    print(f"Doctor: {len(problems)} problem(s), {len(warnings)} warning(s).")
    return 1 if problems else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "doctor":
        return run_doctor(parse_doctor_args(argv[1:]))

    args = parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)-8s] %(name)-12s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if args.check_config:
        return run_doctor(args)

    watch_dirs: List[Path] = list(args.watch or [])
    if args.demo:
        demo_dir = Path("/tmp/aegis_demo")
        setup_demo(demo_dir)
        watch_dirs.append(demo_dir)
    if not watch_dirs:
        print("[!] --watch <directory> is required unless --demo is used.\n")
        return 1
    for d in watch_dirs:
        if not d.exists():
            print(f"[!] Watch directory does not exist: {d}\n")
            return 1

    if args.snapshot_dir:
        args.snapshot_dir.mkdir(parents=True, exist_ok=True)
    args.log_file.parent.mkdir(parents=True, exist_ok=True)

    try:
        policy = PolicyEngine(args.config)
    except PolicyConfigError as exc:
        print(f"[!] {exc}\n")
        return 2
    audit = AuditLogger(args.log_file, max_bytes=args.log_max_bytes)
    alerts = AlertManager(
        AlertConfig(
            webhook_url=args.webhook,
            dedupe_window_seconds=args.alert_dedupe_window,
        )
    )

    print(BANNER)
    pad = 16
    div = "─" * 64
    print(f"  {div}")
    print(f"  {'Version':<{pad}}: {__version__}")
    print(f"  {'Watching':<{pad}}: {', '.join(str(d) for d in watch_dirs)}")
    print(f"  {'Policy':<{pad}}: {args.config}")
    print(f"  {'Audit log':<{pad}}: {args.log_file}")
    mode = (
        "DRY RUN — detection only, no signals"
        if args.dry_run
        else f"LIVE — response: {args.response}"
    )
    print(f"  {'Mode':<{pad}}: {mode}")
    if args.webhook:
        print(f"  {'Webhook':<{pad}}: {_webhook_display(args.webhook)}")
    if args.snapshot_dir:
        print(f"  {'Snapshots':<{pad}}: {args.snapshot_dir}")
    print(f"  {'Honeypot reset':<{pad}}: {args.reset_after:.0f}s after last access")
    print(f"  {div}\n")

    daemon = AegisDaemon(
        watch_dir=watch_dirs,
        policy=policy,
        audit=audit,
        alerts=alerts,
        dry_run=args.dry_run,
        snapshot_dir=args.snapshot_dir,
        reset_after_seconds=args.reset_after,
        response=args.response,
        status_file=args.status_file,
        stats_interval_seconds=args.stats_interval,
        canary_callback_url=args.canary_callback,
    )

    def _shutdown(signum, frame):  # noqa: ANN001 - signal handler signature
        print("\n[*] AegisMimic shutting down.")
        daemon.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    daemon.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
