import io
import json
import sys
from pathlib import Path

from sessionsleuth.cli import EXIT_FINDINGS, EXIT_INTEGRITY, EXIT_OK, main
from sessionsleuth.requirement_proof import build_proof_plan


def test_demo_and_init_dry_run_cli(
    tmp_path: Path, monkeypatch: object, capsys: object
) -> None:
    assert main(["demo"]) == EXIT_OK
    output = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "synthetic; no model or network call" in output
    assert "[FAIL] R1" in output
    assert "[INDETERMINATE] R3" in output

    monkeypatch.chdir(tmp_path)  # type: ignore[attr-defined]
    assert (
        main(["init", "--agent", "codex", "--dry-run"])
        == EXIT_OK
    )
    output = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "SEMANTIC SESSION AUDIT: OFF" in output
    assert "sessionsleuth verify-current --workspace ." in output
    assert not (tmp_path / ".codex" / "hooks.json").exists()
    assert not (tmp_path / ".sessionsleuth" / "policy.json").exists()


def test_proof_verify_cli_returns_findings_for_missing_evidence(
    tmp_path: Path, capsys: object
) -> None:
    plan = build_proof_plan(
        [
            {
                "id": "R1",
                "text": "Create a release note",
                "acceptance_criteria": [],
                "proofs": [
                    {"id": "P1", "kind": "file_exists", "path": "RELEASE.md"}
                ],
            }
        ],
        workspace=tmp_path,
    )
    plan_path = tmp_path / "proof-plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")

    assert (
        main(
            [
                "proof",
                "verify",
                str(plan_path),
                "--workspace",
                str(tmp_path),
            ]
        )
        == EXIT_FINDINGS
    )
    assert "Requirement proof: FAIL" in capsys.readouterr().out  # type: ignore[attr-defined]

    assert (
        main(
            [
                "proof",
                "verify",
                str(plan_path),
                "--workspace",
                str(tmp_path),
                "--output",
                str(tmp_path / "receipt.json"),
            ]
        )
        == 2
    )
    assert "must be outside" in capsys.readouterr().err  # type: ignore[attr-defined]


def test_proof_receipt_verify_cli(tmp_path: Path, capsys: object) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "README.md").write_text("proof", encoding="utf-8")
    plan = build_proof_plan(
        [
            {
                "id": "R1",
                "text": "Keep proof documentation",
                "acceptance_criteria": [],
                "proofs": [
                    {"id": "P1", "kind": "file_exists", "path": "README.md"}
                ],
            }
        ],
        workspace=workspace,
    )
    from sessionsleuth.requirement_proof import verify_proof_plan

    receipt = verify_proof_plan(plan, workspace=workspace)
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    assert main(["proof", "receipt-verify", str(receipt_path)]) == EXIT_OK
    assert "Requirement proof receipt: VERIFIED" in capsys.readouterr().out  # type: ignore[attr-defined]


def test_inspect_json_and_fail_threshold(
    claude_fixture: Path, capsys: object
) -> None:
    assert main(["inspect", str(claude_fixture), "--format", "json"]) == EXIT_OK
    output = capsys.readouterr().out  # type: ignore[attr-defined]
    assert json.loads(output)["schema"] == "sessionsleuth.forensic-report.v1"

    assert main(["inspect", str(claude_fixture), "--fail-on", "high"]) == EXIT_FINDINGS


def test_bundle_verify_and_tamper_exit_codes(
    tmp_path: Path, claude_fixture: Path, capsys: object
) -> None:
    output = tmp_path / "case"
    assert main(["inspect", str(claude_fixture), "--output", str(output)]) == EXIT_OK
    capsys.readouterr()  # type: ignore[attr-defined]
    report = output / "report.json"
    assert main(["verify", str(report), "--source", str(claude_fixture)]) == EXIT_OK

    value = json.loads(report.read_text(encoding="utf-8"))
    value["analysis"]["finding_count"] = 999
    report.write_text(json.dumps(value), encoding="utf-8")
    assert main(["verify", str(report)]) == EXIT_INTEGRITY


def test_compare_cli(tmp_path: Path, claude_fixture: Path, codex_fixture: Path) -> None:
    output = tmp_path / "comparison.json"
    assert (
        main(
            [
                "compare",
                str(claude_fixture),
                str(codex_fixture),
                "--format",
                "json",
                "--output",
                str(output),
            ]
        )
        == EXIT_OK
    )
    assert json.loads(output.read_text(encoding="utf-8"))["schema"] == "sessionsleuth.comparison.v1"


def test_hmac_sealed_bundle_requires_external_key_policy(
    tmp_path: Path, claude_fixture: Path, capsys: object
) -> None:
    key = tmp_path / "case.key"
    key.write_bytes(b"s" * 32)
    key.chmod(0o600)
    output = tmp_path / "sealed"
    assert (
        main(
            [
                "inspect",
                str(claude_fixture),
                "--hmac-key-file",
                str(key),
                "--output",
                str(output),
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()  # type: ignore[attr-defined]

    report = output / "report.json"
    assert main(["verify", str(report)]) == EXIT_INTEGRITY
    assert (
        main(["verify", str(report), "--hmac-key-file", str(key)])
        == EXIT_OK
    )


def test_setup_dry_run_and_policy_init_cli(
    tmp_path: Path, monkeypatch: object, capsys: object
) -> None:
    monkeypatch.chdir(tmp_path)  # type: ignore[attr-defined]
    assert (
        main(
            [
                "setup",
                "--agent",
                "codex",
                "--mode",
                "enforce",
                "--session-audit",
                "advisory",
                "--dry-run",
                "--format",
                "json",
            ]
        )
        == EXIT_OK
    )
    result = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert result["integrations"][0]["changed"] is True
    assert result["policy"]["mode"] == "enforce"
    assert result["policy"]["session_audit_mode"] == "advisory"
    assert not (tmp_path / ".codex" / "hooks.json").exists()
    assert not (tmp_path / ".sessionsleuth" / "policy.json").exists()

    assert (
        main(
            [
                "policy",
                "init",
                "--mode",
                "enforce",
                "--session-audit",
                "advisory",
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()  # type: ignore[attr-defined]
    policy = json.loads(
        (tmp_path / ".sessionsleuth" / "policy.json").read_text(encoding="utf-8")
    )
    assert policy["mode"] == "enforce"
    assert policy["session_audit"]["mode"] == "advisory"


def test_internal_hook_cli_accepts_strict_payload(
    tmp_path: Path, monkeypatch: object, capsys: object
) -> None:
    payload = {
        "session_id": "cli-session",
        "transcript_path": "/private/transcript.jsonl",
        "cwd": str(tmp_path),
        "hook_event_name": "SessionStart",
        "source": "startup",
    }
    monkeypatch.setattr(  # type: ignore[attr-defined]
        sys,
        "stdin",
        io.StringIO(json.dumps(payload)),
    )

    assert (
        main(
            [
                "hook",
                "--agent",
                "codex",
                "--state-dir",
                str(tmp_path / "state"),
            ]
        )
        == EXIT_OK
    )
    assert capsys.readouterr().out == ""  # type: ignore[attr-defined]
