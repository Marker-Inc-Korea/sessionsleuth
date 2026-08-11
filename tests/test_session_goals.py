import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.cli import EXIT_OK, main
from sessionsleuth.contracts import load_schema
from sessionsleuth.delegation import delegation_inbox
from sessionsleuth.parsers import parse_session
from sessionsleuth.session_goals import (
    SessionAuditError,
    _collect_messages,
    audit_sessions,
    session_message_sha256,
)

_SYNTHETIC_TOKEN = "sk-" + "ABCDEFGHIJKLMNOPQRST"


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "final-artifact"
    workspace.mkdir()
    (workspace / "result.json").write_text(
        '{"status":"complete"}\n',
        encoding="utf-8",
    )
    (workspace / "test_result.py").write_text(
        "import json\n\n"
        "def test_result():\n"
        "    assert json.load(open('result.json'))['status'] == 'complete'\n",
        encoding="utf-8",
    )
    return workspace


def _session(path: Path, *, partial: bool = False) -> Path:
    records: list[dict[str, object]] = [
        {
            "timestamp": "2026-08-10T01:00:00Z",
            "type": "session_meta",
            "payload": {
                "session_id": "session-audit-test",
                "timestamp": "2026-08-10T01:00:00Z",
                "cwd": "/private/original-workspace",
                "cli_version": "0.150.0",
                "model_provider": "openai",
                "originator": "codex_cli",
            },
        },
        {
            "timestamp": "2026-08-10T01:00:01Z",
            "type": "event_msg",
            "payload": {
                "type": "user_message",
                "message": (
                    "Create a CSV result. The temporary token is "
                    f"{_SYNTHETIC_TOKEN} and call 010-1234-5678."
                ),
                "images": [],
            },
        },
        {
            "timestamp": "2026-08-10T01:00:02Z",
            "type": "event_msg",
            "payload": {
                "type": "agent_message",
                "message": "I will create the CSV now.",
                "phase": "commentary",
            },
        },
        {
            "timestamp": "2026-08-10T01:00:03Z",
            "type": "event_msg",
            "payload": {
                "type": "user_message",
                "message": "Replace the CSV requirement with a JSON result.",
                "images": [],
            },
        },
        {
            "timestamp": "2026-08-10T01:00:04Z",
            "type": "event_msg",
            "payload": {
                "type": "user_message",
                "message": "Also add a regression test for the JSON result.",
                "images": [],
            },
        },
    ]
    if partial:
        records.append(
            {
                "timestamp": "2026-08-10T01:00:05Z",
                "type": "future_unrecognized_record",
                "payload": {"opaque": True},
            }
        )
    path.write_text(
        "".join(json.dumps(item, separators=(",", ":")) + "\n" for item in records),
        encoding="utf-8",
    )
    return path


def _fake_codex(bin_directory: Path) -> None:
    executable = bin_directory / "codex"
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        "prompt = sys.stdin.read()\n"
        "assert '--ephemeral' in sys.argv\n"
        "assert '--ignore-user-config' in sys.argv\n"
        "assert '--ignore-rules' in sys.argv\n"
        "assert '--sandbox' in sys.argv and 'read-only' in sys.argv\n"
        "assert '--skip-git-repo-check' in sys.argv\n"
        "counter = pathlib.Path(os.environ['FAKE_CODEX_COUNTER'])\n"
        "count = int(counter.read_text()) + 1 if counter.exists() else 1\n"
        "counter.write_text(str(count), encoding='utf-8')\n"
        "if '<session_transcript' in prompt:\n"
        "    assert os.environ['FAKE_SECRET'] not in prompt\n"
        "    assert '010-1234-5678' not in prompt\n"
        "    assert '[REDACTED:api-token]' in prompt\n"
        "    assert '[REDACTED:kr-phone]' in prompt\n"
        "    if os.environ.get('MUTATE_TARGET'):\n"
        "        target = pathlib.Path(os.environ['MUTATE_TARGET'])\n"
        "        original = target.read_bytes()\n"
        "        target.write_text('temporary mutation', encoding='utf-8')\n"
        "        target.write_bytes(original)\n"
        "    evidence = ['M9999'] if os.environ.get('INVALID_EVIDENCE') else ['M0001']\n"
        "    confidence = 'low' if os.environ.get('LOW_CONFIDENCE') else 'high'\n"
        "    uncertainty_impact = 'material' if os.environ.get('AMBIGUOUS') else 'non_material'\n"
        "    has_uncertainty = os.environ.get('AMBIGUOUS') or os.environ.get('NON_MATERIAL')\n"
        "    uncertainties = [{'text':'The requested JSON schema is unclear.',"
        "'requirement_ids':['R2'],'impact':uncertainty_impact}] if has_uncertainty else []\n"
        "    payload = {\n"
        "      'title': 'Produce the requested JSON artifact',\n"
        "      'objective': 'Produce a JSON result and its regression test.',\n"
        "      'requirements': [\n"
        "        {'id':'R1','status':'superseded','text':'Produce a CSV result.',"
        "'acceptance_criteria':[],'evidence_message_ids':evidence,"
        "'superseded_by':'R2','confidence':'high'},\n"
        "        {'id':'R2','status':'active','text':'Produce a JSON result.',"
        "'acceptance_criteria':['result.json records complete status'],"
        "'evidence_message_ids':['M0003'],'superseded_by':None,'confidence':confidence},\n"
        "        {'id':'R3','status':'active','text':'Add a regression test.',"
        "'acceptance_criteria':['the test covers result.json'],"
        "'evidence_message_ids':['M0004'],'superseded_by':None,'confidence':'high'}],\n"
        "      'constraints': [], 'uncertainties': uncertainties}\n"
        "elif '<delegation_contract>' in prompt:\n"
        "    if os.environ.get('AMBIGUOUS'):\n"
        "        assert 'Requirement recovery uncertainty affecting R2' in prompt\n"
        "    payload = {\n"
        "      'overall_verdict':'pass',\n"
        "      'summary':'The JSON artifact and regression test are present.',\n"
        "      'criteria':[\n"
        "        {'id':'C1','verdict':'pass','reason':'The JSON result records completion.',"
        "'evidence':['result.json:1']},\n"
        "        {'id':'C2','verdict':'pass','reason':'The regression test reads and checks the result.',"
        "'evidence':['test_result.py:3']}],\n"
        "      'risks':[], 'recommended_actions':[]}\n"
        "else:\n"
        "    raise AssertionError('unexpected SessionSleuth prompt')\n"
        "output = pathlib.Path(sys.argv[sys.argv.index('--output-last-message') + 1])\n"
        "output.write_text(json.dumps(payload), encoding='utf-8')\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)


def _fake_claude(bin_directory: Path) -> None:
    executable = bin_directory / "claude"
    structured = {
        "overall_verdict": "pass",
        "summary": "The JSON artifact and regression test are present.",
        "criteria": [
            {
                "id": "C1",
                "verdict": "pass",
                "reason": "The JSON result records completion.",
                "evidence": ["result.json:1"],
            },
            {
                "id": "C2",
                "verdict": "pass",
                "reason": "The regression test checks the result.",
                "evidence": ["test_result.py:3"],
            },
        ],
        "risks": [],
        "recommended_actions": [],
    }
    envelope = json.dumps({"structured_output": structured})
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "assert '<delegation_contract>' in sys.stdin.read()\n"
        f"print({envelope!r})\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)


def _configure_fake_codex(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Path, Path]:
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries)
    counter = tmp_path / "codex-count.txt"
    monkeypatch.setenv("FAKE_CODEX_COUNTER", str(counter))
    monkeypatch.setenv("FAKE_SECRET", _SYNTHETIC_TOKEN)
    monkeypatch.setenv("PATH", f"{binaries}{os.pathsep}{os.environ['PATH']}")
    return binaries, counter


def test_control_feedback_can_be_excluded_without_storing_raw_text(
    tmp_path: Path,
) -> None:
    source = _session(tmp_path / "session.jsonl")
    trace = parse_session(source, agent="codex", purpose="requirements")
    control = "Replace the CSV requirement with a JSON result."

    messages, _redacted, excluded = _collect_messages(
        (trace,),
        excluded_user_message_sha256=frozenset(
            {session_message_sha256(control)}
        ),
    )

    assert excluded == 1
    assert all(control not in message.text for message in messages)
    assert any("regression test" in message.text for message in messages)


def test_audit_session_recovers_requirements_and_reviews_non_git_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _, counter = _configure_fake_codex(tmp_path, monkeypatch)

    audit = audit_sessions(
        workspace,
        [source],
        extractor="codex",
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert counter.read_text(encoding="utf-8") == "2"
    assert audit["verdict"] == "pass"
    requirements = audit["ledger"]["requirements"]
    assert [item["status"] for item in requirements] == [
        "superseded",
        "active",
        "active",
    ]
    assert requirements[0]["superseded_by"] == "R2"
    assert requirements[0]["review"] is None
    assert [item["review"]["id"] for item in requirements[1:]] == ["C1", "C2"]
    assert audit["transcript"]["redacted_before_extraction"] is True
    assert audit["extractor"]["workspace"]["unchanged_during_extraction"] is True
    assert "session_transcript_redacted" in audit["reason_codes"]
    Draft202012Validator(load_schema("session-audit")).validate(audit)

    inbox = delegation_inbox(workspace, state_root=state)
    assert inbox["counts"]["verified"] == 1
    audit_files = list(state.rglob("session-audits/*.json"))
    assert len(audit_files) == 1
    persisted = audit_files[0].read_text(encoding="utf-8")
    assert _SYNTHETIC_TOKEN not in persisted
    assert "010-1234-5678" not in persisted


def test_audit_session_cli_uses_separate_workspace_and_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _, counter = _configure_fake_codex(tmp_path, monkeypatch)

    exit_code = main(
        [
            "audit-session",
            str(source),
            "--workspace",
            str(workspace),
            "--extractor",
            "codex",
            "--reviewer",
            "codex",
            "--timeout",
            "30",
            "--state-dir",
            str(state),
        ]
    )

    assert exit_code == EXIT_OK
    assert counter.read_text(encoding="utf-8") == "2"
    output = capsys.readouterr().out
    assert "Session audit: PASS" in output
    assert "[SUPERSEDED / NOT-REVIEWED] R1" in output
    assert "[ACTIVE / PASS] R2" in output


def test_verify_current_cli_runs_end_to_end_with_explicit_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _, counter = _configure_fake_codex(tmp_path, monkeypatch)

    exit_code = main(
        [
            "verify-current",
            "--workspace",
            str(workspace),
            "--source",
            str(source),
            "--extractor",
            "codex",
            "--reviewer",
            "codex",
            "--timeout",
            "30",
            "--state-dir",
            str(state),
        ]
    )

    assert exit_code == EXIT_OK
    assert counter.read_text(encoding="utf-8") == "2"
    output = capsys.readouterr().out
    assert "Session selection: explicit" in output
    assert "Session audit: PASS" in output


def test_audit_session_cli_resolves_current_codex_thread(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    thread_id = "019fe9ad-d1e1-7992-a253-181d2b8b7c9a"
    session_root = tmp_path / "codex-home" / "sessions" / "2026" / "08" / "10"
    session_root.mkdir(parents=True)
    source = _session(session_root / f"rollout-now-{thread_id}.jsonl")
    state = tmp_path / "state"
    _, counter = _configure_fake_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    monkeypatch.setenv("CODEX_THREAD_ID", thread_id)

    exit_code = main(
        [
            "audit-session",
            "--current",
            "--workspace",
            str(workspace),
            "--extractor",
            "codex",
            "--reviewer",
            "codex",
            "--timeout",
            "30",
            "--state-dir",
            str(state),
        ]
    )

    assert exit_code == EXIT_OK
    assert source.exists()
    assert counter.read_text(encoding="utf-8") == "2"


def test_auto_uses_same_agent_extractor_and_cross_vendor_reviewer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    binaries, counter = _configure_fake_codex(tmp_path, monkeypatch)
    _fake_claude(binaries)

    audit = audit_sessions(
        workspace,
        [source],
        timeout_seconds=30,
        state_root=state,
    )

    assert counter.read_text(encoding="utf-8") == "1"
    assert audit["extractor"]["agent"] == "codex"
    assert audit["extractor"]["cross_vendor"] is False
    assert audit["review"]["reviewer"]["agent"] == "claude-code"
    assert audit["review"]["reviewer"]["cross_vendor"] is True
    assert audit["verdict"] == "pass"


def test_partial_session_forces_indeterminate_despite_model_pass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "partial.jsonl", partial=True)
    state = tmp_path / "state"
    _configure_fake_codex(tmp_path, monkeypatch)

    audit = audit_sessions(
        workspace,
        [source],
        extractor="codex",
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert audit["review"]["model_verdict"] == "pass"
    assert audit["verdict"] == "indeterminate"
    assert "incomplete_session_source" in audit["reason_codes"]
    assert audit["sources"][0]["completeness"] == "partial"


def test_invalid_extractor_evidence_is_rejected_before_review(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _, counter = _configure_fake_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("INVALID_EVIDENCE", "1")

    with pytest.raises(SessionAuditError, match="known evidence") as error:
        audit_sessions(
            workspace,
            [source],
            extractor="codex",
            reviewer="codex",
            timeout_seconds=30,
            state_root=state,
        )

    assert error.value.code == "invalid_goal_evidence"
    assert counter.read_text(encoding="utf-8") == "1"
    assert not list(state.rglob("goal.json"))


def test_session_source_cannot_be_inside_reviewed_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(workspace / "raw-session.jsonl")
    _configure_fake_codex(tmp_path, monkeypatch)

    with pytest.raises(SessionAuditError) as error:
        audit_sessions(
            workspace,
            [source],
            extractor="codex",
            reviewer="codex",
            timeout_seconds=30,
            state_root=tmp_path / "state",
        )

    assert error.value.code == "session_source_inside_workspace"


def test_low_confidence_active_requirement_forces_indeterminate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _configure_fake_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("LOW_CONFIDENCE", "1")

    audit = audit_sessions(
        workspace,
        [source],
        extractor="codex",
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert audit["review"]["model_verdict"] == "pass"
    assert audit["verdict"] == "indeterminate"
    assert "low_confidence_active_requirement" in audit["reason_codes"]


def test_material_uncertainty_is_delegated_to_semantic_reviewer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _configure_fake_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("AMBIGUOUS", "1")

    audit = audit_sessions(
        workspace,
        [source],
        extractor="codex",
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert audit["review"]["model_verdict"] == "pass"
    assert audit["verdict"] == "pass"
    assert "ambiguous_session_goal_ledger" in audit["reason_codes"]
    assert "ambiguous_session_goal_ledger" not in audit["review"]["reason_codes"]


def test_non_material_uncertainty_remains_visible_without_forcing_verdict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _configure_fake_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("NON_MATERIAL", "1")

    audit = audit_sessions(
        workspace,
        [source],
        extractor="codex",
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert audit["verdict"] == "pass"
    assert audit["ledger"]["uncertainties"][0]["impact"] == "non_material"
    assert "ambiguous_session_goal_ledger" not in audit["reason_codes"]


def test_change_then_restore_during_extraction_forces_indeterminate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    source = _session(tmp_path / "session.jsonl")
    state = tmp_path / "state"
    _configure_fake_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("MUTATE_TARGET", str(workspace / "result.json"))

    audit = audit_sessions(
        workspace,
        [source],
        extractor="codex",
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    extraction_workspace = audit["extractor"]["workspace"]
    assert extraction_workspace["unchanged_during_extraction"] is True
    assert extraction_workspace["mutation_monitor"]["changed"] is True
    assert audit["verdict"] == "indeterminate"
    assert (
        "workspace_mutation_observed_during_goal_extraction"
        in audit["reason_codes"]
    )
