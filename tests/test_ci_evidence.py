import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.ci_evidence import (
    CIEvidenceError,
    ci_status_document,
    create_ci_evidence,
    hmac_key_id,
    load_ci_evidence,
    load_trusted_ci_validations,
    verify_and_store_ci_evidence,
)
from sessionsleuth.ci_trust import (
    load_ci_trust,
    make_ci_trust_issuer,
    trust_policy_document,
    write_ci_trust,
)
from sessionsleuth.cli import EXIT_OK, main
from sessionsleuth.contracts import load_schema
from sessionsleuth.gate_policy import load_policy, write_suggested_policy
from sessionsleuth.gate_state import git_head, latest_receipt
from sessionsleuth.hooks import handle_hook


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


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    _git(workspace, "init", "--quiet")
    _git(workspace, "config", "user.email", "ci@example.com")
    _git(workspace, "config", "user.name", "CI Test")
    (workspace / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (workspace / "tests").mkdir()
    (workspace / "tests" / "test_demo.py").write_text(
        "def test_ok(): assert True\n",
        encoding="utf-8",
    )
    (workspace / "src").mkdir()
    (workspace / "src" / "demo.py").write_text("VALUE = 1\n", encoding="utf-8")
    write_suggested_policy(workspace, mode="enforce")
    _git(workspace, "add", ".")
    _git(workspace, "commit", "-m", "fixture", "--quiet")
    return workspace


def _key(tmp_path: Path, value: bytes = b"k" * 32) -> tuple[Path, bytes]:
    path = tmp_path / f"{value[:1].decode('ascii')}.key"
    path.write_bytes(value)
    path.chmod(0o600)
    return path, value


def _install_hmac_trust(workspace: Path, key: bytes) -> None:
    issuer = make_ci_trust_issuer(
        issuer_id="trusted-ci",
        kind="hmac-sha256",
        provider="generic",
        repository="marker/demo",
        check_ids=("python-tests",),
        max_age_seconds=3600,
        key_id=hmac_key_id(key),
        signer_workflow=None,
        source_ref=None,
        require_protected_ref=False,
        deny_self_hosted_runners=False,
    )
    _path, trust, changed = write_ci_trust(workspace, issuer)
    assert changed is True
    Draft202012Validator(load_schema("ci-trust-policy")).validate(
        trust_policy_document(trust)
    )
    _git(workspace, "add", ".sessionsleuth/ci-trust.json")
    _git(workspace, "commit", "-m", "CI trust", "--quiet")


def _write_evidence(path: Path, evidence: dict[str, object]) -> None:
    path.write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _payload(workspace: Path, event: str, *, session: str) -> dict[str, object]:
    return {
        "session_id": session,
        "transcript_path": "/private/transcript.jsonl",
        "cwd": str(workspace),
        "hook_event_name": event,
    }


def test_hmac_ci_evidence_verifies_and_is_commit_policy_bound(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    _key_path, key = _key(tmp_path)
    _install_hmac_trust(workspace, key)
    policy = load_policy(workspace)
    trust = load_ci_trust(workspace)
    evidence = create_ci_evidence(
        workspace,
        checks=(("python-tests", "passed"),),
        provider="generic",
        repository="marker/demo",
        run_id="pipeline-1",
        key=key,
        environment={},
    )
    evidence_path = tmp_path / "ci-evidence.json"
    _write_evidence(evidence_path, evidence)

    receipt, receipt_path = verify_and_store_ci_evidence(
        workspace,
        evidence_path,
        trust=trust,
        issuer_id="trusted-ci",
        key=key,
        state_root=tmp_path / "state",
    )

    assert receipt_path.stat().st_mode & 0o077 == 0
    assert receipt["successful_check_ids"] == ["python-tests"]
    Draft202012Validator(load_schema("ci-evidence")).validate(evidence)
    Draft202012Validator(load_schema("ci-verification-receipt")).validate(receipt)
    validations = load_trusted_ci_validations(
        workspace,
        policy=policy,
        trust=trust,
        commit_sha=git_head(workspace),
        state_root=tmp_path / "state",
    )
    assert validations[0].check_ids == ("python-tests",)
    status = ci_status_document(
        workspace,
        policy=policy,
        trust=trust,
        commit_sha=git_head(workspace),
        state_root=tmp_path / "state",
    )
    Draft202012Validator(load_schema("ci-status")).validate(status)
    assert status["workspace_clean"] is True
    assert status["gate_eligible"] is True

    (workspace / "src" / "demo.py").write_text("VALUE = 9\n", encoding="utf-8")
    dirty_status = ci_status_document(
        workspace,
        policy=policy,
        trust=trust,
        commit_sha=git_head(workspace),
        state_root=tmp_path / "state",
    )
    assert dirty_status["valid_receipts"]
    assert dirty_status["workspace_clean"] is False
    assert dirty_status["gate_eligible"] is False


def test_ci_evidence_rejects_wrong_key_expiry_tamper_and_symlink(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    _key_path, key = _key(tmp_path)
    _install_hmac_trust(workspace, key)
    evidence = create_ci_evidence(
        workspace,
        checks=(("python-tests", "passed"),),
        provider="generic",
        repository="marker/demo",
        key=key,
        environment={},
    )
    evidence_path = tmp_path / "evidence.json"
    _write_evidence(evidence_path, evidence)
    trust = load_ci_trust(workspace)

    with pytest.raises(CIEvidenceError, match="not trusted"):
        verify_and_store_ci_evidence(
            workspace,
            evidence_path,
            trust=trust,
            issuer_id="trusted-ci",
            key=b"w" * 32,
            state_root=tmp_path / "wrong-state",
        )
    with pytest.raises(CIEvidenceError, match="expired"):
        verify_and_store_ci_evidence(
            workspace,
            evidence_path,
            trust=trust,
            issuer_id="trusted-ci",
            key=key,
            state_root=tmp_path / "expired-state",
            now=datetime.now(timezone.utc) + timedelta(days=2),
        )

    tampered = json.loads(evidence_path.read_text(encoding="utf-8"))
    tampered["checks"][0]["status"] = "failed"
    tampered_path = tmp_path / "tampered.json"
    _write_evidence(tampered_path, tampered)
    with pytest.raises(CIEvidenceError, match="body digest"):
        load_ci_evidence(tampered_path)

    link = tmp_path / "linked.json"
    link.symlink_to(evidence_path)
    with pytest.raises(CIEvidenceError, match="non-symlink"):
        load_ci_evidence(link)


def test_github_attestation_uses_pinned_identity_arguments(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    issuer = make_ci_trust_issuer(
        issuer_id="github-main",
        kind="github-attestation",
        provider="github-actions",
        repository="marker/demo",
        check_ids=("python-tests",),
        max_age_seconds=3600,
        key_id=None,
        signer_workflow="marker/demo/.github/workflows/tests.yml",
        source_ref="refs/heads/main",
        require_protected_ref=False,
        deny_self_hosted_runners=True,
    )
    _path, trust, _changed = write_ci_trust(workspace, issuer)
    evidence = create_ci_evidence(
        workspace,
        checks=(("python-tests", "passed"),),
        provider="github-actions",
        repository="marker/demo",
        run_id="123",
        ref="refs/heads/main",
        environment={},
    )
    evidence_path = tmp_path / "github-evidence.json"
    _write_evidence(evidence_path, evidence)
    binary_directory = tmp_path / "bin"
    binary_directory.mkdir()
    arguments_path = tmp_path / "gh-arguments.txt"
    fake_gh = binary_directory / "gh"
    fake_gh.write_text(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$GH_ARGS_FILE\"\n"
        "printf '%s\\n' '[{\"verificationResult\":{\"statement\":{}}}]'\n",
        encoding="utf-8",
    )
    fake_gh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{binary_directory}:/usr/bin:/bin")
    monkeypatch.setenv("GH_ARGS_FILE", str(arguments_path))

    receipt, _path = verify_and_store_ci_evidence(
        workspace,
        evidence_path,
        trust=trust,
        issuer_id="github-main",
        state_root=tmp_path / "state",
    )

    arguments = arguments_path.read_text(encoding="utf-8").splitlines()
    assert arguments[:3] == ["attestation", "verify", str(evidence_path)]
    assert ["--repo", "marker/demo"] == arguments[3:5]
    assert "--signer-workflow" in arguments
    assert "--source-digest" in arguments
    assert "--source-ref" in arguments
    assert "--deny-self-hosted-runners" in arguments
    assert receipt["verification_kind"] == "github-attestation"


def test_hmac_ci_trust_can_require_source_and_protected_ref(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    _key_path, key = _key(tmp_path)
    issuer = make_ci_trust_issuer(
        issuer_id="gitlab-main",
        kind="hmac-sha256",
        provider="gitlab-ci",
        repository="marker/group/demo",
        check_ids=("python-tests",),
        max_age_seconds=3600,
        key_id=hmac_key_id(key),
        signer_workflow=None,
        source_ref="main",
        require_protected_ref=True,
        deny_self_hosted_runners=False,
    )
    _path, trust, _changed = write_ci_trust(workspace, issuer)
    evidence = create_ci_evidence(
        workspace,
        checks=(("python-tests", "passed"),),
        provider="gitlab-ci",
        repository="marker/group/demo",
        ref="main",
        key=key,
        environment={"CI_COMMIT_REF_PROTECTED": "false"},
    )
    evidence_path = tmp_path / "unprotected.json"
    _write_evidence(evidence_path, evidence)

    with pytest.raises(CIEvidenceError, match="not from a protected ref"):
        verify_and_store_ci_evidence(
            workspace,
            evidence_path,
            trust=trust,
            issuer_id="gitlab-main",
            key=key,
            state_root=tmp_path / "state",
        )


def test_verified_ci_evidence_satisfies_gate_only_for_clean_commit(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    _key_path, key = _key(tmp_path)
    _install_hmac_trust(workspace, key)
    state = tmp_path / "state"
    session = "ci-gate-session"
    start = _payload(workspace, "SessionStart", session=session)
    start["source"] = "startup"
    assert handle_hook(start, agent="claude-code", state_root=state) is None

    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    write = _payload(workspace, "PostToolUse", session=session)
    write.update(
        {
            "tool_name": "Write",
            "tool_use_id": "write-1",
            "tool_input": {"file_path": str(workspace / "src" / "demo.py")},
            "tool_response": {"success": True},
        }
    )
    assert handle_hook(write, agent="claude-code", state_root=state) is None
    _git(workspace, "add", "src/demo.py")
    _git(workspace, "commit", "-m", "agent change", "--quiet")
    commit_event = _payload(workspace, "PostToolUse", session=session)
    commit_event.update(
        {
            "tool_name": "Bash",
            "tool_use_id": "commit-1",
            "tool_input": {"command": "git commit -am 'agent change'"},
            "tool_response": {"success": True},
        }
    )
    assert handle_hook(commit_event, agent="claude-code", state_root=state) is None

    evidence = create_ci_evidence(
        workspace,
        checks=(("python-tests", "passed"),),
        provider="generic",
        repository="marker/demo",
        key=key,
        environment={},
    )
    evidence_path = tmp_path / "gate-evidence.json"
    _write_evidence(evidence_path, evidence)
    receipt, _path = verify_and_store_ci_evidence(
        workspace,
        evidence_path,
        trust=load_ci_trust(workspace),
        issuer_id="trusted-ci",
        key=key,
        state_root=state,
    )
    stop = _payload(workspace, "Stop", session=session)
    stop["background_tasks"] = []
    assert handle_hook(stop, agent="claude-code", state_root=state) is None
    gate_receipt = latest_receipt(workspace, root=state)
    assert gate_receipt is not None and gate_receipt["verdict"] == "pass"
    assert receipt["receipt_sha256"] in gate_receipt["evidence"]["validation_evidence_sha256"]

    dirty_session = "dirty-session"
    dirty_start = _payload(workspace, "SessionStart", session=dirty_session)
    dirty_start["source"] = "startup"
    handle_hook(dirty_start, agent="claude-code", state_root=state)
    (workspace / "src" / "demo.py").write_text("VALUE = 3\n", encoding="utf-8")
    dirty_write = _payload(workspace, "PostToolUse", session=dirty_session)
    dirty_write.update(
        {
            "tool_name": "Write",
            "tool_input": {"file_path": str(workspace / "src" / "demo.py")},
            "tool_response": {"success": True},
        }
    )
    handle_hook(dirty_write, agent="claude-code", state_root=state)
    dirty_stop = _payload(workspace, "Stop", session=dirty_session)
    dirty_stop["background_tasks"] = []
    blocked = handle_hook(dirty_stop, agent="claude-code", state_root=state)
    assert blocked is not None and blocked["decision"] == "block"


def test_ci_cli_hmac_workflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workspace = _workspace(tmp_path)
    key_path, _key_value = _key(tmp_path)
    monkeypatch.chdir(workspace)
    assert main(
        [
            "ci",
            "trust-init",
            "--issuer",
            "trusted-ci",
            "--kind",
            "hmac-sha256",
            "--repository",
            "marker/demo",
            "--check-id",
            "python-tests",
            "--hmac-key-file",
            str(key_path),
        ]
    ) == EXIT_OK
    capsys.readouterr()
    _git(workspace, "add", ".sessionsleuth/ci-trust.json")
    _git(workspace, "commit", "-m", "trust", "--quiet")
    evidence_path = tmp_path / "cli-evidence.json"
    assert main(
        [
            "ci",
            "emit",
            "--provider",
            "generic",
            "--repository",
            "marker/demo",
            "--check",
            "python-tests=passed",
            "--hmac-key-file",
            str(key_path),
            "--output",
            str(evidence_path),
        ]
    ) == EXIT_OK
    capsys.readouterr()
    state = tmp_path / "cli-state"
    assert main(
        [
            "ci",
            "verify",
            str(evidence_path),
            "--issuer",
            "trusted-ci",
            "--hmac-key-file",
            str(key_path),
            "--state-dir",
            str(state),
        ]
    ) == EXIT_OK
    capsys.readouterr()
    assert main(
        ["ci", "status", "--state-dir", str(state), "--format", "json"]
    ) == EXIT_OK
    status = json.loads(capsys.readouterr().out)
    assert status["valid_receipts"][0]["check_ids"] == ["python-tests"]
    assert status["workspace_clean"] is True
    assert status["gate_eligible"] is True
