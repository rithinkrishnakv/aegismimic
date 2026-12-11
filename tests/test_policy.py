import hashlib

import pytest

from core.policy import PolicyConfigError, PolicyEngine


def write(tmp_path, text):
    p = tmp_path / "policy.yaml"
    p.write_text(text)
    return PolicyEngine(p)


SHELLS = """
authorized_rules:
  - name: shells
    exe_patterns: ["/bin/bash"]
    users: ["youruser"]
"""


def test_and_default_allows_exact_match(tmp_path, proc):
    e = write(tmp_path, SHELLS)
    assert e.evaluate(proc("/bin/bash", "youruser")).authorized


def test_and_default_rejects_wrong_user(tmp_path, proc):
    # Regression: pre-1.0 OR default authorized bash for ANY user.
    e = write(tmp_path, SHELLS)
    assert not e.evaluate(proc("/bin/bash", "www-data")).authorized


def test_and_default_rejects_wrong_exe(tmp_path, proc):
    # Regression: pre-1.0 OR default authorized ANY binary for the user.
    e = write(tmp_path, SHELLS)
    assert not e.evaluate(proc("/tmp/malware", "youruser")).authorized


def test_explicit_or_opt_in(tmp_path, proc):
    e = write(
        tmp_path,
        SHELLS.replace(
            'users: ["youruser"]', 'users: ["youruser"]\n    require_all: false'
        ),
    )
    assert e.evaluate(proc("/bin/bash", "www-data")).authorized
    assert e.evaluate(proc("/tmp/malware", "youruser")).authorized


def test_user_case_insensitive(tmp_path, proc):
    e = write(tmp_path, SHELLS)
    assert e.evaluate(proc("/bin/bash", "YourUser")).authorized


def test_exe_glob(tmp_path, proc):
    e = write(
        tmp_path,
        'authorized_rules:\n  - name: tools\n    exe_patterns: ["/usr/bin/*"]\n',
    )
    assert e.evaluate(proc("/usr/bin/ls", "anyone")).authorized
    assert not e.evaluate(proc("/tmp/ls", "anyone")).authorized


def test_exe_paths_exact(tmp_path, proc):
    e = write(tmp_path, 'authorized_rules:\n  - name: x\n    exe_paths: ["/bin/ls"]\n')
    assert e.evaluate(proc("/bin/ls", "a")).authorized
    assert not e.evaluate(proc("/usr/bin/ls", "a")).authorized


def test_parent_pattern_and(tmp_path, proc):
    e = write(
        tmp_path,
        """
authorized_rules:
  - name: py-from-shell
    exe_patterns: ["/usr/bin/python3"]
    parent_exe_patterns: ["/bin/bash"]
""",
    )
    assert e.evaluate(proc("/usr/bin/python3", "u", parent="/bin/bash")).authorized
    assert not e.evaluate(
        proc("/usr/bin/python3", "u", parent="/usr/sbin/cron")
    ).authorized


def test_cmdline_pattern(tmp_path, proc):
    e = write(
        tmp_path,
        """
authorized_rules:
  - name: deploy
    exe_patterns: ["/usr/bin/python3"]
    cmdline_patterns: ["*deploy.py --prod*"]
    users: ["deploy"]
""",
    )
    good = proc(
        "/usr/bin/python3",
        "deploy",
        cmdline=["/usr/bin/python3", "deploy.py", "--prod"],
    )
    bad = proc("/usr/bin/python3", "deploy", cmdline=["/usr/bin/python3", "evil.py"])
    assert e.evaluate(good).authorized
    assert not e.evaluate(bad).authorized


def test_exe_sha256_pinning(tmp_path, proc):
    binary = tmp_path / "tool"
    binary.write_bytes(b"fake-binary-content")
    digest = hashlib.sha256(b"fake-binary-content").hexdigest()
    e = write(
        tmp_path,
        f"""
authorized_rules:
  - name: pinned
    exe_sha256: ["{digest}"]
    users: ["backup"]
""",
    )
    assert e.evaluate(proc(str(binary), "backup")).authorized
    assert not e.evaluate(proc(str(binary), "www-data")).authorized
    binary.write_bytes(b"tampered")
    assert not e.evaluate(proc(str(binary), "backup")).authorized


def test_missing_file_deny_all(tmp_path, proc):
    e = PolicyEngine(tmp_path / "nope.yaml")
    assert e.deny_all
    v = e.evaluate(proc("/bin/bash", "youruser"))
    assert not v.authorized and "DENY-ALL" in v.reason


def test_empty_rules_deny(tmp_path, proc):
    e = write(tmp_path, "authorized_rules: []\n")
    assert not e.evaluate(proc("/bin/bash", "youruser")).authorized


@pytest.mark.parametrize(
    "text",
    [
        "authorized_rules: [unclosed",
        "- just\n- a\n- list\n",
        "bogus_top: 1\n",
        "authorized_rules:\n  - name: x\n    bogus_key: 1\n",
        "authorized_rules:\n  - name: x\n    exe_patterns: [1, 2]\n",
        "authorized_rules:\n  - name: x\n    require_all: maybe\n    users: [a]\n",
        "authorized_rules:\n  - name: empty\n",
        "authorized_rules:\n  - name: x\n    exe_sha256: ['nothex']\n",
        "authorized_rules: notalist\n",
    ],
)
def test_malformed_policy_raises(tmp_path, text):
    with pytest.raises(PolicyConfigError):
        write(tmp_path, text)


def test_string_value_coerced_to_list(tmp_path, proc):
    e = write(tmp_path, "authorized_rules:\n  - name: x\n    users: root\n")
    assert e.evaluate(proc("/anything", "root")).authorized


def test_matched_rule_name(tmp_path, proc):
    e = write(tmp_path, SHELLS)
    assert e.evaluate(proc("/bin/bash", "youruser")).matched_rule == "shells"


def test_shipped_config_valid(proc):
    from pathlib import Path

    e = PolicyEngine(Path("config/policy.yaml"))
    assert len(e.rules) >= 5
    # The shipped interactive-shells rule must not authorize www-data.
    assert not e.evaluate(proc("/bin/bash", "www-data")).authorized
