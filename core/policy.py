"""
core/policy.py — Authorization rule engine.

Policies are defined in config/policy.yaml as a whitelist.
Any process NOT matching at least one rule is treated as unauthorized.

Rule matching supports:
  exe_paths           — exact binary path match
  exe_patterns        — glob patterns (fnmatch) on the binary path
  exe_sha256          — pinned SHA-256 of the binary (strong allowlisting)
  users               — allowed usernames (case-insensitive, empty = any)
  parent_exe_patterns — required parent process patterns
  cmdline_patterns    — glob patterns on the joined command line
  require_all         — AND logic (default) vs OR logic (explicit opt-in)

Secure by default:
  · Missing policy file → DENY-ALL mode.
  · Multi-condition rules require ALL conditions by default. Before
    v1.0.0 the default was OR, which silently authorized e.g. bash for
    every user and every binary for the named user. OR is still
    available with an explicit ``require_all: false`` — use it only
    when you truly mean "any of these".
  · Malformed policy files raise PolicyConfigError instead of being
    silently treated as DENY-ALL, so typos surface at startup.
"""

import hashlib
import logging
import os
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    import yaml

    YAML_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without PyYAML
    YAML_AVAILABLE = False

from core.process import ProcessInfo

log = logging.getLogger("policy")

_RULE_KEYS = {
    "name",
    "exe_paths",
    "exe_patterns",
    "exe_sha256",
    "users",
    "parent_exe_patterns",
    "cmdline_patterns",
    "require_all",
}
_LIST_KEYS = (
    "exe_paths",
    "exe_patterns",
    "exe_sha256",
    "users",
    "parent_exe_patterns",
    "cmdline_patterns",
)


class PolicyConfigError(ValueError):
    """Raised when the policy file exists but is malformed."""


@dataclass
class PolicyVerdict:
    authorized: bool
    matched_rule: Optional[str] = None
    reason: Optional[str] = None


@dataclass
class AuthRule:
    name: str
    exe_paths: List[str] = field(default_factory=list)
    exe_patterns: List[str] = field(default_factory=list)
    exe_sha256: List[str] = field(default_factory=list)  # lowercase hex
    users: List[str] = field(default_factory=list)  # stored lowercase
    parent_exe_patterns: List[str] = field(default_factory=list)
    cmdline_patterns: List[str] = field(default_factory=list)
    require_all: bool = True  # True = AND (safe default), False = OR


class PolicyEngine:
    """
    Evaluates whether a process is authorized to access the honey directory.
    Implements whitelist semantics: explicit allow, implicit deny.
    """

    def __init__(self, config_path: Path):
        self.config_path = Path(config_path)
        self.rules: List[AuthRule] = []
        self.deny_all = False
        self._hash_cache: Dict[Tuple[str, int, int], Optional[str]] = {}
        self._load()

    # ── Loading / validation ─────────────────────────────────────────

    def _load(self) -> None:
        if not self.config_path.exists():
            log.warning(
                "Policy file not found: %s — running in DENY-ALL mode "
                "(every accessor flagged).",
                self.config_path,
            )
            self.deny_all = True
            return

        if not YAML_AVAILABLE:
            raise PolicyConfigError(
                "PyYAML is not installed; cannot load policy. "
                "Install with: pip install pyyaml"
            )

        try:
            with open(self.config_path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except yaml.YAMLError as exc:
            raise PolicyConfigError(
                f"Policy file {self.config_path} is not valid YAML: {exc}"
            ) from exc
        except OSError as exc:
            raise PolicyConfigError(
                f"Cannot read policy file {self.config_path}: {exc}"
            ) from exc

        self.rules = self._parse(data)
        log.info(
            "Policy loaded: %d authorized rules from %s",
            len(self.rules),
            self.config_path,
        )

    def _parse(self, data) -> List[AuthRule]:
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise PolicyConfigError(
                f"Policy file {self.config_path}: top level must be a mapping, "
                f"got {type(data).__name__}."
            )
        unknown_top = set(data) - {"authorized_rules"}
        if unknown_top:
            raise PolicyConfigError(
                f"Policy file {self.config_path}: unknown top-level key(s) "
                f"{sorted(unknown_top)}; only 'authorized_rules' is supported."
            )
        raw_rules = data.get("authorized_rules", [])
        if raw_rules is None:
            raw_rules = []
        if not isinstance(raw_rules, list):
            raise PolicyConfigError(
                f"Policy file {self.config_path}: 'authorized_rules' must be a list."
            )

        rules: List[AuthRule] = []
        for idx, rule_data in enumerate(raw_rules):
            where = f"authorized_rules[{idx}]"
            if not isinstance(rule_data, dict):
                raise PolicyConfigError(
                    f"Policy file {self.config_path}: {where} must be a mapping."
                )
            unknown = set(rule_data) - _RULE_KEYS
            if unknown:
                raise PolicyConfigError(
                    f"Policy file {self.config_path}: {where} has unknown "
                    f"key(s) {sorted(unknown)}; supported: {sorted(_RULE_KEYS)}."
                )
            name = rule_data.get("name", f"rule-{idx}")
            if not isinstance(name, str) or not name.strip():
                raise PolicyConfigError(
                    f"Policy file {self.config_path}: {where}.name must be a "
                    "non-empty string."
                )
            lists: Dict[str, List[str]] = {}
            for key in _LIST_KEYS:
                value = rule_data.get(key, [])
                if value is None:
                    value = []
                if isinstance(value, str):
                    value = [value]
                if not isinstance(value, list) or not all(
                    isinstance(v, str) for v in value
                ):
                    raise PolicyConfigError(
                        f"Policy file {self.config_path}: {where}.{key} must be "
                        "a list of strings."
                    )
                lists[key] = value
            require_all = rule_data.get("require_all", True)
            if not isinstance(require_all, bool):
                raise PolicyConfigError(
                    f"Policy file {self.config_path}: {where}.require_all must "
                    "be true or false."
                )
            for digest in lists["exe_sha256"]:
                d = digest.strip().lower()
                if len(d) != 64 or any(c not in "0123456789abcdef" for c in d):
                    raise PolicyConfigError(
                        f"Policy file {self.config_path}: {where}.exe_sha256 "
                        f"entry {digest!r} is not a SHA-256 hex digest."
                    )
            rule = AuthRule(
                name=name,
                exe_paths=lists["exe_paths"],
                exe_patterns=lists["exe_patterns"],
                exe_sha256=[d.strip().lower() for d in lists["exe_sha256"]],
                users=[u.lower() for u in lists["users"]],
                parent_exe_patterns=lists["parent_exe_patterns"],
                cmdline_patterns=lists["cmdline_patterns"],
                require_all=require_all,
            )
            if not any(
                (
                    rule.exe_paths,
                    rule.exe_patterns,
                    rule.exe_sha256,
                    rule.users,
                    rule.parent_exe_patterns,
                    rule.cmdline_patterns,
                )
            ):
                raise PolicyConfigError(
                    f"Policy file {self.config_path}: {where} ('{name}') has "
                    "no conditions and would match nothing; remove it or add "
                    "exe_patterns/users/etc."
                )
            if not require_all:
                log.warning(
                    "Policy rule '%s' uses require_all: false (OR logic) — "
                    "it matches when ANY single condition matches. Make sure "
                    "that is intentional.",
                    name,
                )
            rules.append(rule)
        return rules

    # ── Evaluation ───────────────────────────────────────────────────

    def evaluate(self, proc: ProcessInfo) -> PolicyVerdict:
        """
        Check the process against all rules.
        Returns authorized=True if ANY rule matches (whitelist OR logic at
        rule level). Within a rule, require_all controls AND/OR between
        conditions; the default is AND.
        """
        for rule in self.rules:
            if self._matches_rule(proc, rule):
                return PolicyVerdict(authorized=True, matched_rule=rule.name)
        return PolicyVerdict(
            authorized=False,
            reason=self._violation_summary(proc),
        )

    def _matches_rule(self, proc: ProcessInfo, rule: AuthRule) -> bool:
        checks: List[bool] = []

        if rule.exe_paths or rule.exe_patterns:
            checks.append(
                proc.exe in rule.exe_paths
                or any(fnmatch(proc.exe, p) for p in rule.exe_patterns)
            )

        if rule.exe_sha256:
            digest = self._exe_sha256(proc.exe)
            checks.append(digest is not None and digest in rule.exe_sha256)

        if rule.users:
            checks.append(proc.username.lower() in rule.users)

        if rule.parent_exe_patterns:
            checks.append(
                any(fnmatch(proc.parent_exe or "", p) for p in rule.parent_exe_patterns)
            )

        if rule.cmdline_patterns:
            joined = " ".join(proc.cmdline)
            checks.append(any(fnmatch(joined, p) for p in rule.cmdline_patterns))

        if not checks:
            return False  # Empty rule matches nothing (also rejected at load)

        return all(checks) if rule.require_all else any(checks)

    def _exe_sha256(self, exe: str) -> Optional[str]:
        """SHA-256 of the binary at ``exe``, cached by (path, mtime, size)."""
        try:
            st = os.stat(exe)
        except OSError:
            return None
        key = (exe, st.st_mtime_ns, st.st_size)
        if key in self._hash_cache:
            return self._hash_cache[key]
        digest: Optional[str] = None
        try:
            h = hashlib.sha256()
            with open(exe, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            digest = h.hexdigest()
        except OSError:
            digest = None
        if len(self._hash_cache) > 512:
            self._hash_cache.clear()
        self._hash_cache[key] = digest
        return digest

    def _violation_summary(self, proc: ProcessInfo) -> str:
        if self.deny_all or not self.rules:
            return "DENY-ALL mode (no policy rules loaded)"
        parts = [f"No rule authorizes exe='{proc.exe}'"]
        if proc.username and proc.username != "unknown":
            parts.append(f"user='{proc.username}'")
        if proc.parent_exe and proc.parent_exe not in ("unknown", ""):
            parts.append(f"parent='{proc.parent_exe}'")
        return " | ".join(parts)
