# Changelog

All notable changes to AegisMimic are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/);
versions follow [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-12-11

First professional release. **Breaking:** policy rules now require ALL
conditions by default (see Fixed). Review `require_all` in your policy
before upgrading.

### Fixed
- **Policy whitelist hole:** multi-condition rules defaulted to OR logic,
  so `exe: /bin/bash` + `users: [you]` authorized bash for every user
  and every binary for you. AND is now the default; OR requires an
  explicit `require_all: false` and logs a warning.
- **Kill safety:** PID 1, the daemon, and its ancestor chain are never
  signalled; a process group containing a protected PID is never
  group-killed (falls back to the single offending PID).
- Process inspector no longer fabricates info for dead PIDs.
- README documented Docker files that had been pruned from the repo;
  Dockerfile and compose files restored.
- Webhook URL no longer printed in full at startup (host only).
- Malformed policy files now fail loudly with a clear error instead of
  silently degrading.

### Added
- Response modes: `--response kill|quarantine|alert`. Quarantine sends
  SIGSTOP, freezing the offender for forensics instead of destroying it.
- Multiple honey directories: repeat `--watch`.
- `aegismimic doctor` / `--check-config` self-test (policy, permissions,
  watch dirs, inotify, privileges).
- Policy: `cmdline_patterns` and `exe_sha256` hash pinning.
- Per-deployment decoy credentials (unique, format-plausible, no
  "DECOY" markers) and optional `--canary-callback` URL (off by default).
- Alert deduplication window (`--alert-dedupe-window`, default 300s).
- Audit log size rotation (`--log-max-bytes`), JSON `--status-file`,
  periodic `--stats-interval` summary, DAEMON_STOP stats event.
- Tamper warnings for world-writable watch dir / policy / log directory.
- `pyproject.toml` packaging with `aegismimic` console entry point;
  `python3 aegismimic.py` from a clone still works.
- 82-test pytest suite; CI runs ruff + mypy + pytest on Python 3.9–3.12.

### Changed
- Bounded event queue (drops counted, never unbounded memory growth).
- Handled-PID tracking pruned (1h / 10k cap) instead of growing forever.

## [0.x] — 2026-06

Initial public versions: inotify watcher, /proc PID resolution, YAML
policy whitelist, Chameleon decoy state machine, process-group kill,
forensic snapshots, Slack/Discord/generic webhooks, NDJSON audit log,
systemd installer.
