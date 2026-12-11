<div align="center">

<img src="banner.svg" width="100%" alt="AegisMimic Banner"/>

<br/>

[![CI](https://github.com/rithinkrishnakv/aegismimic/actions/workflows/ci.yml/badge.svg)](https://github.com/rithinkrishnakv/aegismimic/actions)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://kernel.org/)

**A honey directory engine for Linux servers.**
Place convincing fake credentials where attackers look first.
The moment an unauthorized process touches them, it is fingerprinted,
the directory shifts state, and the process is killed, frozen for
forensics, or alerted on — your choice of response mode.

</div>

---

## How it works

```
Unauthorized process touches honey directory
        │
        ▼
  inotify event ──► /proc scan resolves the accessor's PID
        │
        ▼
  Policy check (YAML whitelist, AND logic by default)
        │
   ┌────┴─────────────┐
AUTHORIZED        UNAUTHORIZED
log, continue     ├─ forensic snapshot (/proc: env, maps, net, I/O)
                  ├─ ENGAGED state (extra decoys + canary token)
                  ├─ response: kill │ quarantine (SIGSTOP) │ alert
                  ├─ webhook alert (Slack / Discord / generic, deduped)
                  └─ NDJSON audit event (SIEM-ready, rotated)
```

Decoy credentials are generated **per deployment**: every installation
presents unique, format-plausible fake keys (no "DECOY" markers for an
attacker to spot), so a leaked decoy traces back to the deployment that
issued it. The values are cryptographically invalid and grant access to
nothing.

## Features

| Layer | What it does |
|:------|:-------------|
| inotify watcher | Kernel file-access events, zero polling; multiple `--watch` directories |
| PID resolver | Scans `/proc/*/fd/*` with retry; maps/birth-time fallback for transient accessors |
| Policy engine | YAML whitelist: exe path/glob, **SHA-256 pinning**, users, parent exe, cmdline patterns; AND by default, validated at startup |
| Chameleon | `NORMAL → ENGAGED` state machine; per-deployment decoys + unique canary token, auto-reset |
| Response modes | `kill` (SIGTERM→SIGKILL, process group), `quarantine` (SIGSTOP freeze), `alert` (never signal) |
| Kill safety | PID 1, the daemon, and its ancestors are never signalled; groups containing protected PIDs are never group-killed |
| Snapshots | Env, maps, network, I/O captured from `/proc` before the response |
| Alerting | Slack / Discord / generic webhook, deduplicated per exe+user+file |
| Audit log | NDJSON with size rotation; stats event on shutdown; optional JSON status file |
| Doctor | `aegismimic doctor` validates policy, permissions, watch dirs, inotify |
| Dry run | Full detection and logging, zero signals — start here |

## Install

```bash
git clone https://github.com/rithinkrishnakv/aegismimic
cd aegismimic
pip install .            # provides the `aegismimic` command
# or, without installing:
pip install -r requirements.txt
python3 aegismimic.py --help
```

Requires Linux and Python 3.9+. Production use needs **root** (full
`/proc` visibility and signal capability).

### systemd (recommended for host protection)

```bash
sudo ./install.sh --watch /opt/aegismimic/honey
sudo nano /etc/aegismimic/policy.yaml   # set YOUR username/processes
sudo systemctl start aegismimic
sudo journalctl -u aegismimic -f
```

### Docker

| Mode | Protected | How |
|:-----|:----------|:----|
| `docker compose up` | Container only (dev/test lab) | Shared volume, container `/proc` |
| `docker compose -f docker-compose.host.yml up` | Host machine | `pid: host` + host volume; edit the path first |
| `sudo ./install.sh` | Host machine | Native systemd — **recommended** |

A container only sees its own PID namespace by default; the dev compose
file does **not** protect your host. The host compose file is powerful
and dangerous in equal measure — review the policy before starting it,
and prefer `quarantine` or `alert` response until you trust your rules.

## Quickstart

```bash
# 1. Validate everything first
aegismimic doctor --watch /secure/keys --config config/policy.yaml

# 2. Safe demo — creates /tmp/aegis_demo, detects, never signals
sudo aegismimic --demo --dry-run

# 3. Live, alert-only while you tune the policy (recommended first week)
sudo aegismimic --watch /secure/keys --response alert \
    --webhook https://hooks.slack.com/services/...

# 4. Full response, multiple traps, forensics + status file
sudo aegismimic --watch /secure/keys --watch /srv/secrets \
    --response quarantine \
    --snapshot-dir /var/log/aegismimic/snapshots \
    --status-file /var/log/aegismimic/status.json
```

## Policy configuration

Whitelist semantics: anything not matching a rule is unauthorized.
Missing policy file = DENY-ALL. Malformed policy = startup error.

```yaml
authorized_rules:
  # ALL conditions must match (AND is the default)
  - name: "interactive-shells"
    exe_patterns: ["/bin/bash", "/bin/zsh"]
    users: ["youruser", "root"]

  # Strongest allowlist: pin the binary hash
  - name: "pinned-backup"
    exe_sha256: ["<sha256sum of the binary>"]
    users: ["backup"]

  # Python only from your shell, never from cron
  - name: "python-from-shell"
    exe_patterns: ["/usr/bin/python3"]
    parent_exe_patterns: ["/bin/bash"]
```

> **Upgrading from 0.x:** rules previously matched on ANY condition (OR).
> AND is now the default — a rule like "bash + youruser" no longer
> authorizes bash for everyone. OR remains available per-rule with
> `require_all: false`, and logs a warning. Review your policy.

## Audit log

NDJSON, one event per line, rotated by size (`--log-max-bytes`):

```json
{"event_type": "UNAUTHORIZED_ACCESS", "pid": 31337, "exe": "/tmp/malware",
 "username": "www-data", "trigger_file": "aws_credentials",
 "violation_reason": "No rule authorizes exe='/tmp/malware' | user='www-data'",
 "details": {"response": "quarantine", "watch_dir": "/secure/keys"},
 "timestamp": "2026-12-11T06:51:46Z"}
```

```bash
jq 'select(.event_type == "UNAUTHORIZED_ACCESS")' audit/aegismimic.log
```

## Safety model & limitations — read this

- **Start in `alert` or `--dry-run`.** A wrong policy in `kill` mode
  terminates real processes. Protected-PID checks reduce blast radius;
  they do not make a bad policy safe.
- **Transient accessors:** inotify carries no PID, so the accessor is
  resolved via `/proc`. A process that opens, reads, and closes in well
  under a second may exit before resolution and be missed. A fanotify /
  eBPF backend (which delivers the PID directly) is the roadmap fix.
- **Root required** for production. As root, this daemon is a high-value
  target: keep the policy and log directory non-world-writable (doctor
  and startup tamper checks warn you), and review `install.sh` first.
- **Decoys are fake but convincing.** Never point AegisMimic at a
  directory containing real credentials you still use — ENGAGED state
  adds files, and responses signal processes. The trap directory should
  contain only decoys.
- **Canary callback** (`--canary-callback URL`) is off by default; no
  external call is made unless you configure it.
- Linux only. Polling fallback exists if the `inotify` package is absent.

## Development

```bash
pip install -e ".[dev]"
pytest -q          # 82 tests
ruff check .
mypy aegismimic.py core audit
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## Roadmap

- fanotify backend — kernel-delivered PID, closes the transient gap
- eBPF tracepoint fallback (`openat`)
- DEB/RPM packaging
- Email/PagerDuty alerting

## License

[MIT](LICENSE) — Built by **Rimu**

<div align="center"><br/>

*If they're looking — let them find exactly what you want them to find.*

</div>
