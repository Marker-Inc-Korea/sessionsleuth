import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.cli import main
from sessionsleuth.contracts import load_schema
from sessionsleuth.delegation import create_goal
from sessionsleuth.gate_state import (
    EvidenceLedger,
    workspace_locator_sha256,
    workspace_snapshot,
)
from sessionsleuth.ontology import (
    OntologyError,
    build_forensics_ontology,
    load_forensics_ontology,
    query_forensics_ontology,
)
from sessionsleuth.session_goals import SessionAuditError, load_session_audit


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _write_audit(workspace: Path, state: Path) -> Path:
    locator = workspace_locator_sha256(workspace)
    audit = {
        "schema": "sessionsleuth.session-audit.v1",
        "audit_id": "11111111-1111-4111-8111-111111111111",
        "created_at": "2026-08-11T00:00:00Z",
        "workspace_locator_sha256": locator,
        "sources": [
            {
                "agent": "codex",
                "completeness": "complete",
                "parser_coverage": 1.0,
                "recognized_records": 10,
                "valid_source_records": 10,
                "session_id": "private-session-id",
                "source_name": "private-rollout.jsonl",
                "source_sha256": "a" * 64,
            }
        ],
        "ledger": {
            "title": "Private objective",
            "objective": "Implement the private deployment request",
            "constraints": [],
            "uncertainties": [],
            "requirements": [
                {
                    "id": "R1",
                    "status": "superseded",
                    "text": "Use the first private design",
                    "acceptance_criteria": ["Old behavior works"],
                    "evidence": [
                        {
                            "actor": "user",
                            "event_id": "event-private-1",
                            "message_id": "message-private-1",
                            "source_index": 1,
                            "source_line": 12,
                            "source_sha256": "a" * 64,
                            "timestamp": "2026-08-10T00:00:00Z",
                        }
                    ],
                    "superseded_by": "R2",
                    "confidence": "high",
                    "review": None,
                },
                {
                    "id": "R2",
                    "status": "active",
                    "text": "Use the final private design",
                    "acceptance_criteria": ["Final behavior works"],
                    "evidence": [],
                    "superseded_by": None,
                    "confidence": "high",
                    "review": {
                        "id": "C1",
                        "verdict": "fail",
                        "reason": "Missing final evidence",
                        "evidence": [],
                    },
                },
            ],
        },
        "goal": {
            "goal_id": "22222222-2222-4222-8222-222222222222",
            "goal_sha256": "b" * 64,
        },
        "review": {
            "verdict": "fail",
            "model_verdict": "fail",
            "summary": "The private final design is incomplete",
            "risks": [],
            "recommended_actions": [],
            "reason_codes": ["criterion_failed"],
            "reviewer": {
                "agent": "codex",
                "fresh_context": True,
                "read_only": True,
            },
            "workspace": {},
            "receipt_sha256": "c" * 64,
        },
        "verdict": "fail",
        "reason_codes": ["criterion_failed"],
    }
    audit["audit_sha256"] = hashlib.sha256(
        b"sessionsleuth-session-audit-v1\0" + _canonical(audit)
    ).hexdigest()
    directory = state / locator / "session-audits"
    directory.mkdir(parents=True, mode=0o700)
    path = directory / f"{audit['audit_id']}.json"
    path.write_text(json.dumps(audit), encoding="utf-8")
    receipt_directory = state / locator / ("f" * 64)
    receipt_directory.mkdir(mode=0o700)
    receipt = {
        "schema": "sessionsleuth.gate-receipt.v1",
        "agent": "codex",
        "created_at": "2026-08-11T00:01:00Z",
        "workspace_sha256": locator,
        "session_sha256": "f" * 64,
        "verdict": "block",
        "reason_codes": ["missing_evidence"],
        "missing_check_ids": ["tests"],
        "policy_sha256": "d" * 64,
        "evidence_cycle_sha256": "e" * 64,
        "retry_count": 1,
        "evidence": {},
        "privacy": {
            "raw_prompts_stored": False,
            "raw_tool_input_stored": False,
            "raw_tool_output_stored": False,
            "commands_stored": False,
        },
    }
    receipt["receipt_sha256"] = hashlib.sha256(
        b"sessionsleuth-gate-receipt-v1\0" + _canonical(receipt)
    ).hexdigest()
    (receipt_directory / "latest-receipt.json").write_text(
        json.dumps(receipt),
        encoding="utf-8",
    )
    return path


def test_ontology_builds_private_deterministic_graph(tmp_path: Path) -> None:
    workspace = tmp_path / "private-workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    _write_audit(workspace, state)

    first = build_forensics_ontology([workspace], state_root=state)
    second = build_forensics_ontology([workspace], state_root=state)

    Draft202012Validator(load_schema("agent-forensics-ontology")).validate(first)
    assert first["graph_sha256"] == second["graph_sha256"]
    assert first["counts"]["open_requirements"] == 1
    encoded = json.dumps(first, ensure_ascii=False)
    assert str(workspace) not in encoded
    assert "private-session-id" not in encoded
    receipt_sources = [
        source
        for source in first["source_documents"]
        if source["schema"] == "sessionsleuth.gate-receipt.v1"
    ]
    assert receipt_sources
    assert receipt_sources[0]["integrity"] == "verified"
    assert "Use the final private design" not in encoded
    superseded = [edge for edge in first["edges"] if edge["predicate"] == "superseded_by"]
    assert superseded[0]["status"] == "proposed"
    assert superseded[0]["confidence"] == 0.9


def test_ontology_content_is_explicit_opt_in(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    _write_audit(workspace, state)

    graph = build_forensics_ontology(
        [workspace],
        state_root=state,
        include_content=True,
        show_paths=True,
    )

    encoded = json.dumps(graph, ensure_ascii=False)
    assert "Use the final private design" in encoded
    assert "private-session-id" in encoded
    assert str(workspace) in encoded


def test_ontology_omits_legacy_undigested_gate_receipt(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    _write_audit(workspace, state)
    locator = workspace_locator_sha256(workspace)
    receipt_path = next((state / locator).glob("*/latest-receipt.json"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    receipt.pop("receipt_sha256")
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    graph = build_forensics_ontology([workspace], state_root=state)

    assert graph["scope"]["unverified_gate_receipts_omitted"] == 1
    assert all(
        source["schema"] != "sessionsleuth.gate-receipt.v1"
        for source in graph["source_documents"]
    )


def test_ontology_query_returns_open_requirement_context(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    _write_audit(workspace, state)
    graph = build_forensics_ontology([workspace], state_root=state)

    result = query_forensics_ontology(graph, open_requirements=True)

    Draft202012Validator(load_schema("agent-forensics-query")).validate(result)
    requirements = [node for node in result["nodes"] if node["type"] == "requirement"]
    assert [node["status"] for node in requirements].count("failed") == 1
    assert all(node["status"] in {"failed", "superseded"} for node in requirements)
    assert result["counts"]["edges"] > 0


def test_ontology_rejects_tampered_audit_and_symlink_graph(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    audit_path = _write_audit(workspace, state)
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    audit["verdict"] = "pass"
    audit_path.write_text(json.dumps(audit), encoding="utf-8")

    with pytest.raises(SessionAuditError, match="digest verification failed"):
        load_session_audit(audit_path, workspace=workspace)

    graph_path = tmp_path / "graph.json"
    graph_path.write_text("{}", encoding="utf-8")
    link = tmp_path / "linked.json"
    link.symlink_to(graph_path)
    with pytest.raises(OntologyError, match="regular file"):
        load_forensics_ontology(link)


def test_ontology_cli_builds_and_queries_graph(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    _write_audit(workspace, state)
    graph_path = tmp_path / "graph.json"

    assert main(
        [
            "ontology",
            "build",
            "--workspace",
            str(workspace),
            "--state-dir",
            str(state),
            "--output",
            str(graph_path),
        ]
    ) == 0
    assert graph_path.is_file()
    capsys.readouterr()

    assert main(
        [
            "ontology",
            "query",
            str(graph_path),
            "--open-requirements",
        ]
    ) == 0
    output = capsys.readouterr().out
    assert "FAILED" in output
    assert "Use the final private design" not in output


def test_ontology_preserves_gate_history_and_plans_stale_reverification(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "result.txt"
    target.write_text("first", encoding="utf-8")
    state = tmp_path / "state"
    audit_path = _write_audit(workspace, state)
    before = workspace_snapshot(workspace, allow_filesystem=True)
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    audit["verdict"] = "pass"
    audit["review"]["verdict"] = "pass"
    audit["review"]["model_verdict"] = "pass"
    audit["review"]["workspace"] = {
        "before": before.to_dict(),
        "after": before.to_dict(),
    }
    audit["ledger"]["requirements"][1]["review"]["verdict"] = "pass"
    audit.pop("audit_sha256")
    audit["audit_sha256"] = hashlib.sha256(
        b"sessionsleuth-session-audit-v1\0" + _canonical(audit)
    ).hexdigest()
    audit_path.write_text(json.dumps(audit), encoding="utf-8")
    ledger = EvidenceLedger(
        workspace=workspace,
        session_id="temporal-session",
        agent="codex",
        root=state,
    )
    for sequence in range(2):
        ledger.append(
            "gate_decision",
            {
                "verdict": "pass",
                "cycle_sha256": chr(ord("a") + sequence) * 64,
                "reason_codes": [],
                "missing_check_ids": ["python-tests"],
                "policy_sha256": "d" * 64,
                "workspace_state_sha256": before.sha256,
                "retry_count": 0,
            },
        )
    target.write_text("second", encoding="utf-8")

    graph = build_forensics_ontology([workspace], state_root=state)
    result = query_forensics_ontology(graph, reverification_plan=True)

    Draft202012Validator(load_schema("agent-forensics-ontology")).validate(graph)
    Draft202012Validator(load_schema("agent-forensics-query")).validate(result)
    assert graph["counts"]["historical_gate_events"] == 2
    assert graph["counts"]["stale_nodes"] >= 4
    assert result["reverification"]["required"] is True
    assert result["reverification"]["requirement_ids"]
    assert result["reverification"]["check_ids"] == ["python-tests"]
    gate_order = [
        edge
        for edge in graph["edges"]
        if edge["predicate"] == "preceded_by"
        and edge["subject"].startswith("urn:sessionsleuth:gate-event:")
    ]
    assert len(gate_order) == 1


def test_ontology_preserves_all_goal_reviews_and_marks_latest_pass_stale(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "result.txt"
    target.write_text("reviewed", encoding="utf-8")
    state = tmp_path / "state"
    goal = create_goal(
        workspace,
        objective="Complete the reviewed result",
        criteria=("The result is complete",),
        state_root=state,
    )
    snapshot = workspace_snapshot(workspace, allow_filesystem=True)
    directory = (
        state
        / workspace_locator_sha256(workspace)
        / "delegations"
        / goal["goal_id"]
    )
    reviews = directory / "reviews"
    reviews.mkdir(mode=0o700)
    documents = []
    for index, verdict in enumerate(("fail", "pass"), start=1):
        review = {
            "schema": "sessionsleuth.delegation-review.v1",
            "review_id": f"{index}1111111-1111-4111-8111-111111111111",
            "goal_id": goal["goal_id"],
            "created_at": f"2026-08-11T00:0{index}:00Z",
            "goal_sha256": goal["goal_sha256"],
            "verdict": verdict,
            "model_verdict": verdict,
            "summary": f"review {index}",
            "criteria": [
                {
                    "id": "C1",
                    "verdict": verdict,
                    "reason": f"review {index}",
                    "evidence": [],
                }
            ],
            "risks": [],
            "recommended_actions": [],
            "reason_codes": [],
            "reviewer": {"agent": "codex", "fresh_context": True, "read_only": True},
            "confidence": {},
            "workspace": {
                "before": snapshot.to_dict(),
                "after": snapshot.to_dict(),
            },
        }
        review["receipt_sha256"] = hashlib.sha256(
            b"sessionsleuth-delegation-review-v1\0" + _canonical(review)
        ).hexdigest()
        (reviews / f"{review['review_id']}.json").write_text(
            json.dumps(review),
            encoding="utf-8",
        )
        documents.append(review)
    (directory / "latest-review.json").write_text(
        json.dumps(documents[-1]),
        encoding="utf-8",
    )
    target.write_text("changed later", encoding="utf-8")

    graph = build_forensics_ontology([workspace], state_root=state)
    plan = query_forensics_ontology(graph, reverification_plan=True)

    assert graph["counts"]["historical_reviews"] == 2
    goal_nodes = [node for node in graph["nodes"] if node["type"] == "goal"]
    assert goal_nodes[0]["status"] == "stale"
    review_order = [
        edge
        for edge in graph["edges"]
        if edge["predicate"] == "preceded_by"
        and edge["subject"].startswith("urn:sessionsleuth:review:")
    ]
    assert len(review_order) == 1
    assert len(plan["reverification"]["review_ids"]) == 1


def test_reverification_plan_ignores_stale_history_with_newer_evidence() -> None:
    old_review = "urn:sessionsleuth:review:" + ("a" * 64)
    current_review = "urn:sessionsleuth:review:" + ("b" * 64)
    graph = {
        "graph_sha256": "c" * 64,
        "nodes": [
            {
                "id": old_review,
                "type": "review",
                "status": "stale",
                "created_at": "2026-08-10T00:00:00Z",
                "content_sha256": None,
                "properties": {},
            },
            {
                "id": current_review,
                "type": "review",
                "status": "pass",
                "created_at": "2026-08-11T00:00:00Z",
                "content_sha256": None,
                "properties": {},
            },
        ],
        "edges": [
            {
                "id": "urn:sessionsleuth:edge:" + ("d" * 64),
                "subject": current_review,
                "predicate": "preceded_by",
                "object": old_review,
                "status": "asserted",
                "confidence": 1.0,
                "source_document_sha256": "e" * 64,
            }
        ],
    }

    result = query_forensics_ontology(graph, reverification_plan=True)

    assert result["reverification"]["required"] is False
    assert result["reverification"]["review_ids"] == []
    assert result["nodes"] == []
