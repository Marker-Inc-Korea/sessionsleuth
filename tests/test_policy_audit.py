import json
import shutil
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.cli import EXIT_FINDINGS, EXIT_OK, main
from sessionsleuth.contracts import load_schema
from sessionsleuth.gate_policy import POLICY_SCHEMA, load_policy
from sessionsleuth.policy_audit import PolicyAuditError, audit_policy_coverage


def _git(workspace: Path, *arguments: str) -> None:
    executable = shutil.which("git")
    assert executable is not None
    subprocess.run(  # noqa: S603 - test-only fixed executable and controlled argv
        [executable, *arguments],
        cwd=workspace,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _audit_workspace(workspace: Path) -> None:
    _git(workspace, "init", "--quiet")
    (workspace / "src").mkdir()
    (workspace / "src" / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (workspace / "README.md").write_text("# Demo\n", encoding="utf-8")
    (workspace / "config.yaml").write_text("enabled: true\n", encoding="utf-8")
    policy_directory = workspace / ".sessionsleuth"
    policy_directory.mkdir()
    (policy_directory / "policy.json").write_text(
        json.dumps(
            {
                "schema": POLICY_SCHEMA,
                "mode": "enforce",
                "max_retries": 3,
                "allow_unverified_paths": ["**/*.md"],
                "checks": [
                    {
                        "id": "python-tests",
                        "command": "python3 -m pytest",
                        "paths": ["**/*.py"],
                        "required": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    _git(workspace, "add", "--", "src/app.py", "README.md", "config.yaml")


def test_policy_audit_classifies_tracked_paths_without_disclosing_names(
    tmp_path: Path,
) -> None:
    _audit_workspace(tmp_path)

    report = audit_policy_coverage(tmp_path)

    assert report["status"] == "warn"
    assert report["tracked_file_count"] == 3
    assert report["coverage"] == {
        "explicit_required": 1,
        "exempt": 1,
        "generic_fallback": 1,
        "explicit_coverage_percent": 50.0,
    }
    assert report["checks"] == [
        {"check_id": "python-tests", "matched_file_count": 1}
    ]
    assert report["privacy"] == {"raw_paths_included": False}
    assert "path" not in report["generic_fallback_samples"][0]
    assert "config.yaml" not in json.dumps(report)
    Draft202012Validator(load_schema("gate-policy-audit")).validate(report)

    nested_report = audit_policy_coverage(tmp_path / "src")
    assert nested_report["tracked_file_count"] == 3
    assert nested_report["workspace_sha256"] == report["workspace_sha256"]


def test_policy_audit_raw_path_samples_are_explicitly_opt_in(tmp_path: Path) -> None:
    _audit_workspace(tmp_path)

    report = audit_policy_coverage(tmp_path, show_paths=True)

    assert report["privacy"] == {"raw_paths_included": True}
    assert report["generic_fallback_samples"][0]["path"] == "config.yaml"


def test_policy_audit_enforces_repository_bounds_and_git_requirement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _audit_workspace(tmp_path)

    with pytest.raises(PolicyAuditError, match="tracked-file limit"):
        audit_policy_coverage(tmp_path, max_files=2)

    with monkeypatch.context() as context:
        context.setattr("sessionsleuth.policy_audit.MAX_TRACKED_PATH_BYTES", 8)
        with pytest.raises(PolicyAuditError, match="bounded input size"):
            audit_policy_coverage(tmp_path)

    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    try:
        with pytest.raises(PolicyAuditError, match="Git worktree"):
            audit_policy_coverage(outside, policy=load_policy(tmp_path))
    finally:
        outside.rmdir()


def test_policy_audit_cli_can_fail_ci_on_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _audit_workspace(tmp_path)
    monkeypatch.chdir(tmp_path)

    assert main(["policy", "audit", "--format", "json"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["generic_fallback"] == 1

    assert main(["policy", "audit", "--fail-on-fallback"]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "Generic fallback files: 1" in output
    assert "config.yaml" not in output
