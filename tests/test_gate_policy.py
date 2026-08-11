import json
from pathlib import Path

import pytest

from sessionsleuth.gate_policy import (
    POLICY_SCHEMA,
    PolicyError,
    command_matches,
    load_policy,
    matched_checks,
    requirements_for_paths,
    write_suggested_policy,
)


def test_missing_policy_is_advisory_and_raw_free(tmp_path: Path) -> None:
    policy = load_policy(tmp_path)

    assert policy.mode == "advisory"
    assert policy.source == "default"
    assert policy.checks == ()


def test_suggested_python_policy_and_path_requirements(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()

    path, policy, changed = write_suggested_policy(tmp_path, mode="enforce")

    assert changed is True
    assert path.is_file()
    assert policy.mode == "enforce"
    assert policy.check_commands() == {"python-tests": "python3 -m pytest"}
    assert requirements_for_paths(policy, ("src/demo.py",), unknown_paths=False) == (
        ("python-tests",),
        False,
    )
    assert requirements_for_paths(policy, ("README.md",), unknown_paths=False) == (
        (),
        True,
    )


def test_session_audit_policy_is_opt_in_and_strict(tmp_path: Path) -> None:
    path, policy, changed = write_suggested_policy(
        tmp_path,
        mode="enforce",
        session_audit_mode="enforce",
    )

    assert changed is True
    assert policy.session_audit.enabled is True
    assert policy.session_audit.mode == "enforce"
    value = json.loads(path.read_text(encoding="utf-8"))
    assert value["session_audit"]["max_retries"] == 2
    assert value["session_audit"]["timeout_seconds"] == 300

    value["session_audit"]["surprise"] = True
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PolicyError, match="complete supported field set"):
        load_policy(tmp_path)


def test_session_audit_policy_supports_consensus_and_retry_bound(
    tmp_path: Path,
) -> None:
    _path, policy, changed = write_suggested_policy(
        tmp_path,
        mode="advisory",
        session_audit_mode="advisory",
        session_audit_reviewer="consensus",
        session_audit_max_retries=3,
    )

    assert changed is True
    assert policy.session_audit.reviewer == "consensus"
    assert policy.session_audit.max_retries == 3


def test_policy_command_matching_uses_argv_prefix_not_regex(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    _path, policy, _changed = write_suggested_policy(tmp_path, mode="enforce")

    assert command_matches("/usr/bin/python -m pytest -q", "python3 -m pytest")
    assert command_matches(
        "nice -n 19 /tmp/project-venv/bin/python -m pytest -q",
        "python3 -m pytest",
    )
    assert command_matches(
        "nice --adjustment=19 python3 -m pytest -q",
        "python3 -m pytest",
    )
    assert not command_matches("echo python -m pytest", "python3 -m pytest")
    assert not command_matches(
        "nice --unknown python3 -m pytest",
        "python3 -m pytest",
    )
    assert not command_matches("python3 -m pytest || true", "python3 -m pytest")
    assert not command_matches("python3 -m pytest; exit 0", "python3 -m pytest")
    assert not command_matches("python3 -m pytest\nexit 0", "python3 -m pytest")
    assert matched_checks(policy, "python -m pytest -q") == ("python-tests",)


def test_policy_rejects_unknown_fields_and_symlinks(tmp_path: Path) -> None:
    directory = tmp_path / ".sessionsleuth"
    directory.mkdir()
    policy = directory / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "schema": POLICY_SCHEMA,
                "mode": "enforce",
                "max_retries": 3,
                "allow_unverified_paths": [],
                "checks": [],
                "surprise": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="unknown fields"):
        load_policy(tmp_path)

    policy.unlink()
    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    policy.symlink_to(target)
    with pytest.raises(PolicyError, match="non-symlink"):
        load_policy(tmp_path)


def test_policy_init_never_overwrites_existing_file(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    path, _policy, changed = write_suggested_policy(tmp_path, mode="advisory")
    original = path.read_bytes()

    _path, loaded, changed_again = write_suggested_policy(tmp_path, mode="enforce")

    assert changed is True
    assert changed_again is False
    assert loaded.mode == "advisory"
    assert path.read_bytes() == original


def test_policy_rejects_symlink_parent_directory(tmp_path: Path) -> None:
    external = tmp_path / "external"
    external.mkdir()
    (external / "policy.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".sessionsleuth").symlink_to(external, target_is_directory=True)

    with pytest.raises(PolicyError, match="non-symlink directory"):
        load_policy(tmp_path)


def test_policy_rejects_shell_control_operators_in_configured_command(
    tmp_path: Path,
) -> None:
    directory = tmp_path / ".sessionsleuth"
    directory.mkdir()
    (directory / "policy.json").write_text(
        json.dumps(
            {
                "schema": POLICY_SCHEMA,
                "mode": "enforce",
                "max_retries": 3,
                "allow_unverified_paths": [],
                "checks": [
                    {
                        "id": "masked-tests",
                        "command": "python3 -m pytest || true",
                        "paths": ["**/*.py"],
                        "required": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(PolicyError, match="shell control operators"):
        load_policy(tmp_path)


def test_path_matching_preserves_leading_dot_in_hidden_names(tmp_path: Path) -> None:
    directory = tmp_path / ".sessionsleuth"
    directory.mkdir()
    (directory / "policy.json").write_text(
        json.dumps(
            {
                "schema": POLICY_SCHEMA,
                "mode": "enforce",
                "max_retries": 3,
                "allow_unverified_paths": ["env"],
                "checks": [],
            }
        ),
        encoding="utf-8",
    )
    policy = load_policy(tmp_path)

    assert requirements_for_paths(policy, ("env",), unknown_paths=False) == ((), True)
    assert requirements_for_paths(policy, (".env",), unknown_paths=False) == ((), False)
    assert requirements_for_paths(policy, ("./env",), unknown_paths=False) == ((), True)
