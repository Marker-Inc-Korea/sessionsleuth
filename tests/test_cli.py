import io
import json
import sys
from pathlib import Path

from sessionsleuth.cli import EXIT_FINDINGS, EXIT_INTEGRITY, EXIT_OK, main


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
