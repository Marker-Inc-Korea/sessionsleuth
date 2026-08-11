"""Deterministic agent-forensics graph built from integrity-checked state."""

from __future__ import annotations

import hashlib
import json
import stat
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ci_evidence import discover_ci_receipts
from .delegation import (
    delegation_inbox,
    discover_goal_reviews,
    load_goal,
    load_latest_review,
)
from .gate_state import (
    WorkspaceSnapshot,
    discover_evidence_ledgers,
    discover_gate_receipts,
    gate_receipt_integrity,
    git_head,
    load_evidence_ledger,
    read_bounded_json,
    resolve_workspace,
    workspace_locator_sha256,
    workspace_snapshot,
)
from .session_goals import discover_session_audits, load_session_audit

ONTOLOGY_SCHEMA = "sessionsleuth.agent-forensics-ontology.v1"
QUERY_SCHEMA = "sessionsleuth.agent-forensics-query.v1"
MAX_ONTOLOGY_WORKSPACES = 100
MAX_ONTOLOGY_NODES = 50_000
MAX_ONTOLOGY_EDGES = 100_000
MAX_ONTOLOGY_BYTES = 32 * 1024 * 1024
_OPEN_REQUIREMENT_STATUSES = frozenset(
    {"active", "failed", "needs_review", "pending", "stale"}
)
_CONFIDENCE = {"high": 0.9, "medium": 0.7, "low": 0.4}

_CLASSES = (
    ("workspace", "A bounded Git repository or local filesystem workspace."),
    ("agent", "A coding, extraction, or independent review agent."),
    ("session", "One agent conversation identified without exposing its raw ID."),
    ("source_artifact", "An integrity-addressed local session artifact."),
    ("session_audit", "A requirement ledger and review bound to a workspace."),
    ("goal", "A delegated objective with explicit completion criteria."),
    ("requirement", "A versioned request recovered from a session."),
    ("criterion", "One independently assessed completion condition."),
    ("review", "A fresh-context semantic assessment and its mechanical envelope."),
    ("evidence_anchor", "A bounded pointer to session or workspace evidence."),
    ("workspace_snapshot", "A content digest captured at a review boundary."),
    ("gate_receipt", "The latest policy-gate decision for a workspace session."),
    ("gate_event", "One integrity-chained historical policy-gate decision."),
    ("ci_receipt", "A cryptographically verified CI evidence receipt."),
)

_PREDICATES = (
    ("scoped_to", ("session_audit", "goal", "gate_receipt"), ("workspace",), "Binds a record to a workspace."),
    ("performed_by", ("session", "review", "gate_receipt"), ("agent",), "Identifies the responsible agent role."),
    ("extracted_by", ("session_audit",), ("agent",), "Identifies the fresh requirement extractor."),
    ("derived_from", ("session_audit", "session"), ("source_artifact", "session"), "Links a derived record to its source."),
    ("contains", ("session_audit", "goal"), ("requirement", "criterion"), "Declares a bounded child record."),
    ("superseded_by", ("requirement",), ("requirement",), "Records a later request that replaced an earlier one."),
    ("supported_by", ("requirement", "criterion"), ("evidence_anchor",), "Connects a claim to bounded evidence."),
    ("reviews", ("review",), ("goal", "session_audit"), "Identifies the subject of an independent review."),
    ("assesses", ("review",), ("requirement", "criterion"), "Connects a review to an assessed condition."),
    ("implements", ("agent",), ("goal",), "Records the agent named as the implementation worker."),
    ("bound_to", ("review", "gate_receipt"), ("workspace_snapshot",), "Binds a decision to workspace content."),
    ("resulted_in", ("session_audit",), ("review",), "Connects an audit run to its review receipt."),
    ("current_for", ("workspace_snapshot",), ("workspace",), "Identifies the snapshot current at graph construction."),
    ("preceded_by", ("review", "gate_event"), ("review", "gate_event"), "Orders retained decisions within one subject or session."),
    ("invalidated_by", ("review", "gate_receipt", "gate_event", "ci_receipt"), ("workspace_snapshot",), "Records that current workspace state makes prior evidence stale."),
)


class OntologyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _digest(value: Any, *, domain: bytes) -> str:
    return hashlib.sha256(domain + _canonical(value)).hexdigest()


def _text_digest(value: str) -> str:
    return hashlib.sha256(
        b"sessionsleuth-ontology-content-v1\0" + value.encode("utf-8", errors="replace")
    ).hexdigest()


def _identifier(kind: str, value: str) -> str:
    digest = hashlib.sha256(
        b"sessionsleuth-ontology-id-v1\0"
        + kind.encode("ascii")
        + b"\0"
        + value.encode("utf-8", errors="replace")
    ).hexdigest()
    return f"urn:sessionsleuth:{kind}:{digest}"


def _stable_identifier(kind: str, value: str) -> str:
    safe = (
        value
        if value
        and all(character.isalnum() or character in "-_." for character in value)
        else ""
    )
    return f"urn:sessionsleuth:{kind}:{safe}" if safe else _identifier(kind, value)


def _graph_digest(value: Mapping[str, Any]) -> str:
    body = dict(value)
    body.pop("generated_at", None)
    body.pop("graph_sha256", None)
    return _digest(body, domain=b"sessionsleuth-agent-forensics-ontology-v1\0")


def _document_digest(value: Mapping[str, Any]) -> str:
    return _digest(value, domain=b"sessionsleuth-ontology-source-document-v1\0")


def _requirement_status(requirement: Mapping[str, Any]) -> str:
    lifecycle = requirement.get("status")
    if lifecycle in {"superseded", "cancelled"}:
        return str(lifecycle)
    review = requirement.get("review")
    verdict = review.get("verdict") if isinstance(review, Mapping) else None
    return {"pass": "verified", "fail": "failed", "indeterminate": "needs_review"}.get(
        str(verdict),
        "needs_review",
    )


class _GraphBuilder:
    def __init__(self, *, include_content: bool, show_paths: bool) -> None:
        self.include_content = include_content
        self.show_paths = show_paths
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}
        self.sources: dict[str, dict[str, Any]] = {}

    def source(
        self,
        value: Mapping[str, Any],
        *,
        record_id: str,
        declared_sha256: str | None,
        integrity: str,
    ) -> str:
        digest = _document_digest(value)
        self.sources[digest] = {
            "schema": str(value.get("schema", "unknown")),
            "record_id": record_id,
            "content_sha256": digest,
            "declared_sha256": declared_sha256,
            "integrity": integrity,
        }
        return digest

    def node(
        self,
        identifier: str,
        node_type: str,
        *,
        status: str = "unknown",
        created_at: str | None = None,
        content: str | None = None,
        label: str | None = None,
        properties: Mapping[str, Any] | None = None,
    ) -> None:
        if identifier in self.nodes:
            current = self.nodes[identifier]
            if current["type"] != node_type:
                raise OntologyError("ontology_node_conflict", "one node ID has multiple types")
            if current.get("status") in {"unknown", "pending"} and status not in {"unknown", "pending"}:
                current["status"] = status
            if created_at and not current.get("created_at"):
                current["created_at"] = created_at
            if properties:
                current["properties"].update(properties)
            if self.include_content and content is not None:
                current["content"] = content
                current["label"] = label or content[:160]
            return
        if len(self.nodes) >= MAX_ONTOLOGY_NODES:
            raise OntologyError("ontology_node_limit_exceeded", "ontology node bound exceeded")
        node: dict[str, Any] = {
            "id": identifier,
            "type": node_type,
            "status": status,
            "created_at": created_at,
            "content_sha256": _text_digest(content) if content is not None else None,
            "properties": dict(properties or {}),
        }
        if self.include_content and content is not None:
            node["content"] = content
            node["label"] = label or content[:160]
        self.nodes[identifier] = node

    def edge(
        self,
        subject: str,
        predicate: str,
        object_: str,
        *,
        source_sha256: str,
        status: str = "asserted",
        confidence: float = 1.0,
    ) -> None:
        if subject not in self.nodes or object_ not in self.nodes:
            raise OntologyError("ontology_edge_endpoint_missing", "ontology edge endpoint is missing")
        key = f"{subject}\0{predicate}\0{object_}\0{source_sha256}"
        identifier = _identifier("edge", key)
        if len(self.edges) >= MAX_ONTOLOGY_EDGES and identifier not in self.edges:
            raise OntologyError("ontology_edge_limit_exceeded", "ontology edge bound exceeded")
        self.edges[identifier] = {
            "id": identifier,
            "subject": subject,
            "predicate": predicate,
            "object": object_,
            "status": status,
            "confidence": confidence,
            "source_document_sha256": source_sha256,
        }

    def set_status(self, identifier: str, status: str) -> None:
        try:
            self.nodes[identifier]["status"] = status
        except KeyError as exc:
            raise OntologyError(
                "ontology_node_missing",
                "ontology status target is missing",
            ) from exc


def _add_agent(builder: _GraphBuilder, agent: object) -> str | None:
    if not isinstance(agent, str) or not agent:
        return None
    identifier = _stable_identifier("agent", agent)
    builder.node(identifier, "agent", status="active", content=agent)
    return identifier


def _add_snapshot(
    builder: _GraphBuilder,
    value: object,
    *,
    source_sha256: str,
) -> str | None:
    if not isinstance(value, Mapping) or not isinstance(value.get("sha256"), str):
        return None
    sha256 = str(value["sha256"])
    identifier = _stable_identifier("snapshot", sha256)
    builder.node(
        identifier,
        "workspace_snapshot",
        status="complete" if value.get("complete") is True else "incomplete",
        properties={
            "sha256": sha256,
            "kind": value.get("kind"),
            "complete": value.get("complete"),
            "changed_entries": value.get("changed_entries"),
        },
    )
    return identifier


def _snapshot_stale(
    value: object,
    current_snapshot: WorkspaceSnapshot | None,
) -> bool:
    if current_snapshot is None or not current_snapshot.complete or current_snapshot.sha256 is None:
        return False
    if not isinstance(value, Mapping):
        return False
    previous = value.get("sha256")
    return isinstance(previous, str) and previous != current_snapshot.sha256


def _add_review(
    builder: _GraphBuilder,
    review: Mapping[str, Any],
    *,
    goal_id: str,
    goal_node: str,
    current_snapshot: WorkspaceSnapshot | None = None,
    is_latest: bool = False,
) -> tuple[str, str, bool]:
    review_id_value = review.get("review_id") or review.get("receipt_sha256")
    review_id = _stable_identifier("review", str(review_id_value))
    source_sha256 = builder.source(
        review,
        record_id=str(review_id_value),
        declared_sha256=str(review.get("receipt_sha256") or "") or None,
        integrity="verified" if review.get("review_id") else "embedded_reference",
    )
    workspace = review.get("workspace")
    after_snapshot = workspace.get("after") if isinstance(workspace, Mapping) else None
    stale = _snapshot_stale(after_snapshot, current_snapshot)
    original_verdict = str(review.get("verdict", "unknown"))
    builder.node(
        review_id,
        "review",
        status="stale" if stale else original_verdict,
        created_at=str(review.get("created_at")) if review.get("created_at") else None,
        content=str(review.get("summary", "")) or None,
        properties={
            "model_verdict": review.get("model_verdict"),
            "goal_id": goal_id,
            "receipt_sha256": review.get("receipt_sha256"),
            "reason_codes": list(review.get("reason_codes", [])),
            "semantic_verdict_is_ground_truth": False,
            "original_verdict": original_verdict,
            "is_latest": is_latest,
            "stale": stale,
            "stale_reason": "workspace_snapshot_changed" if stale else None,
        },
    )
    builder.edge(review_id, "reviews", goal_node, source_sha256=source_sha256)
    reviewer = review.get("reviewer")
    reviewer_agent = _add_agent(builder, reviewer.get("agent") if isinstance(reviewer, Mapping) else None)
    if reviewer_agent:
        builder.edge(review_id, "performed_by", reviewer_agent, source_sha256=source_sha256)
    if isinstance(workspace, Mapping):
        for boundary in ("before", "after"):
            snapshot = _add_snapshot(builder, workspace.get(boundary), source_sha256=source_sha256)
            if snapshot:
                builder.edge(review_id, "bound_to", snapshot, source_sha256=source_sha256)
    if stale and current_snapshot is not None and current_snapshot.sha256 is not None:
        current_node = _stable_identifier("snapshot", current_snapshot.sha256)
        builder.edge(
            review_id,
            "invalidated_by",
            current_node,
            source_sha256=source_sha256,
        )
    return review_id, source_sha256, stale


def _add_review_criteria(
    builder: _GraphBuilder,
    review: Mapping[str, Any],
    *,
    goal_id: str,
    review_node: str,
    review_source: str,
    stale: bool,
    update_current_status: bool,
) -> None:
    review_criteria = review.get("criteria")
    if not isinstance(review_criteria, list):
        return
    for criterion in review_criteria:
        if not isinstance(criterion, Mapping):
            continue
        local_id = str(criterion.get("id", "unknown"))
        criterion_node = _stable_identifier("criterion", f"{goal_id}.{local_id}")
        verdict = str(criterion.get("verdict", "unknown"))
        status = "stale" if stale and verdict == "pass" else verdict
        builder.node(
            criterion_node,
            "criterion",
            status=status,
        )
        if update_current_status:
            builder.set_status(criterion_node, status)
        builder.edge(review_node, "assesses", criterion_node, source_sha256=review_source)
        evidence = criterion.get("evidence")
        if not isinstance(evidence, list):
            continue
        for index, item in enumerate(evidence, start=1):
            text = str(item)
            evidence_node = _identifier(
                "evidence",
                f"{review_source}\0{local_id}\0{index}\0{text}",
            )
            builder.node(
                evidence_node,
                "evidence_anchor",
                status="asserted",
                content=text,
                properties={"kind": "workspace_reference", "ordinal": index},
            )
            builder.edge(
                criterion_node,
                "supported_by",
                evidence_node,
                source_sha256=review_source,
            )


def _add_goal_state(
    builder: _GraphBuilder,
    workspace: Path,
    workspace_node: str,
    goal_id: str,
    status: str,
    *,
    state_root: str | Path | None,
    current_snapshot: WorkspaceSnapshot | None,
) -> None:
    goal = load_goal(workspace, goal_id, state_root=state_root)
    source_sha256 = builder.source(
        goal,
        record_id=goal_id,
        declared_sha256=str(goal.get("goal_sha256") or "") or None,
        integrity="verified",
    )
    goal_node = _stable_identifier("goal", goal_id)
    builder.node(
        goal_node,
        "goal",
        status=status,
        created_at=str(goal.get("created_at")) if goal.get("created_at") else None,
        content=str(goal.get("objective", "")) or None,
        label=str(goal.get("title", "")) or None,
        properties={
            "goal_sha256": goal.get("goal_sha256"),
            "criteria_source": goal.get("criteria_source"),
            "criterion_count": len(goal.get("criteria", [])),
        },
    )
    builder.edge(goal_node, "scoped_to", workspace_node, source_sha256=source_sha256)
    worker = _add_agent(builder, goal.get("worker_agent"))
    if worker:
        builder.edge(worker, "implements", goal_node, source_sha256=source_sha256)
    criteria = goal.get("criteria")
    if isinstance(criteria, list):
        for criterion in criteria:
            if not isinstance(criterion, Mapping):
                continue
            local_id = str(criterion.get("id", "unknown"))
            criterion_node = _stable_identifier("criterion", f"{goal_id}.{local_id}")
            builder.node(
                criterion_node,
                "criterion",
                status="pending",
                content=str(criterion.get("text", "")) or None,
                properties={"local_id": local_id, "goal_id": goal_id},
            )
            builder.edge(goal_node, "contains", criterion_node, source_sha256=source_sha256)
    latest_review = load_latest_review(workspace, goal_id, state_root=state_root)
    reviews = discover_goal_reviews(workspace, goal_id, state_root=state_root)
    if latest_review is None:
        return
    latest_review_id = str(latest_review.get("review_id"))
    previous_review_node: str | None = None
    latest_stale = False
    for review in reviews or (latest_review,):
        is_latest = str(review.get("review_id")) == latest_review_id
        review_node, review_source, stale = _add_review(
            builder,
            review,
            goal_id=goal_id,
            goal_node=goal_node,
            current_snapshot=current_snapshot,
            is_latest=is_latest,
        )
        _add_review_criteria(
            builder,
            review,
            goal_id=goal_id,
            review_node=review_node,
            review_source=review_source,
            stale=stale,
            update_current_status=is_latest,
        )
        if previous_review_node is not None:
            builder.edge(
                review_node,
                "preceded_by",
                previous_review_node,
                source_sha256=review_source,
            )
        previous_review_node = review_node
        if is_latest:
            latest_stale = stale
    if latest_stale and latest_review.get("verdict") == "pass":
        builder.set_status(goal_node, "stale")


def _add_session_audit(
    builder: _GraphBuilder,
    audit: Mapping[str, Any],
    workspace_node: str,
    *,
    current_snapshot: WorkspaceSnapshot | None,
) -> None:
    audit_id_value = str(audit.get("audit_id"))
    audit_node = _stable_identifier("audit", audit_id_value)
    source_sha256 = builder.source(
        audit,
        record_id=audit_id_value,
        declared_sha256=str(audit.get("audit_sha256") or "") or None,
        integrity="verified",
    )
    ledger = audit.get("ledger")
    objective = str(ledger.get("objective", "")) if isinstance(ledger, Mapping) else ""
    review = audit.get("review")
    review_workspace = review.get("workspace") if isinstance(review, Mapping) else None
    review_after = (
        review_workspace.get("after") if isinstance(review_workspace, Mapping) else None
    )
    audit_stale = (
        str(audit.get("verdict")) == "pass"
        and _snapshot_stale(review_after, current_snapshot)
    )
    builder.node(
        audit_node,
        "session_audit",
        status="stale" if audit_stale else str(audit.get("verdict", "unknown")),
        created_at=str(audit.get("created_at")) if audit.get("created_at") else None,
        content=objective or None,
        properties={
            "audit_sha256": audit.get("audit_sha256"),
            "reason_codes": list(audit.get("reason_codes", [])),
            "stale": audit_stale,
        },
    )
    builder.edge(audit_node, "scoped_to", workspace_node, source_sha256=source_sha256)
    extractor = audit.get("extractor")
    extractor_agent = _add_agent(builder, extractor.get("agent") if isinstance(extractor, Mapping) else None)
    if extractor_agent:
        builder.edge(audit_node, "extracted_by", extractor_agent, source_sha256=source_sha256)
    sources = audit.get("sources")
    if isinstance(sources, list):
        for source in sources:
            if not isinstance(source, Mapping) or not isinstance(source.get("source_sha256"), str):
                continue
            artifact_sha = str(source["source_sha256"])
            artifact_node = _stable_identifier("source", artifact_sha)
            builder.node(
                artifact_node,
                "source_artifact",
                status=str(source.get("completeness", "unknown")),
                content=str(source.get("source_name", "")) or None,
                properties={
                    "sha256": artifact_sha,
                    "parser_coverage": source.get("parser_coverage"),
                    "recognized_records": source.get("recognized_records"),
                    "valid_source_records": source.get("valid_source_records"),
                },
            )
            session_key = str(source.get("session_id") or artifact_sha)
            session_node = _identifier("session", session_key)
            builder.node(
                session_node,
                "session",
                status=str(source.get("completeness", "unknown")),
                content=session_key,
                properties={"session_id_sha256": _text_digest(session_key)},
            )
            builder.edge(session_node, "derived_from", artifact_node, source_sha256=source_sha256)
            builder.edge(audit_node, "derived_from", session_node, source_sha256=source_sha256)
            agent_node = _add_agent(builder, source.get("agent"))
            if agent_node:
                builder.edge(session_node, "performed_by", agent_node, source_sha256=source_sha256)
    goal = audit.get("goal")
    goal_id_value = str(goal.get("goal_id")) if isinstance(goal, Mapping) else audit_id_value
    goal_node = _stable_identifier("goal", goal_id_value)
    goal_status = {"pass": "verified", "fail": "failed", "indeterminate": "needs_review"}.get(
        str(audit.get("verdict")),
        "pending",
    )
    if audit_stale:
        goal_status = "stale"
    builder.node(
        goal_node,
        "goal",
        status=goal_status,
        properties={"goal_sha256": goal.get("goal_sha256") if isinstance(goal, Mapping) else None},
    )
    builder.edge(goal_node, "scoped_to", workspace_node, source_sha256=source_sha256)
    requirements = ledger.get("requirements") if isinstance(ledger, Mapping) else None
    requirement_nodes: dict[str, str] = {}
    if isinstance(requirements, list):
        for requirement in requirements:
            if not isinstance(requirement, Mapping):
                continue
            local_id = str(requirement.get("id", "unknown"))
            requirement_node = _stable_identifier("requirement", f"{audit_id_value}.{local_id}")
            requirement_nodes[local_id] = requirement_node
            requirement_status = _requirement_status(requirement)
            if audit_stale and requirement_status == "verified":
                requirement_status = "stale"
            builder.node(
                requirement_node,
                "requirement",
                status=requirement_status,
                content=str(requirement.get("text", "")) or None,
                properties={
                    "local_id": local_id,
                    "lifecycle_status": requirement.get("status"),
                    "confidence": requirement.get("confidence"),
                    "acceptance_criteria_count": len(requirement.get("acceptance_criteria", [])),
                    "stale": requirement_status == "stale",
                },
            )
            builder.edge(audit_node, "contains", requirement_node, source_sha256=source_sha256)
            evidence = requirement.get("evidence")
            if not isinstance(evidence, list):
                continue
            for anchor in evidence:
                if not isinstance(anchor, Mapping):
                    continue
                anchor_key = f"{anchor.get('source_sha256')}:{anchor.get('source_line')}:{anchor.get('actor')}"
                evidence_node = _identifier("evidence", anchor_key)
                builder.node(
                    evidence_node,
                    "evidence_anchor",
                    status="asserted",
                    created_at=str(anchor.get("timestamp")) if anchor.get("timestamp") else None,
                    properties={
                        "kind": "session_message",
                        "source_sha256": anchor.get("source_sha256"),
                        "source_line": anchor.get("source_line"),
                        "actor": anchor.get("actor"),
                        "message_id_sha256": _text_digest(str(anchor.get("message_id", ""))),
                        "event_id_sha256": _text_digest(str(anchor.get("event_id", ""))),
                    },
                )
                builder.edge(
                    requirement_node,
                    "supported_by",
                    evidence_node,
                    source_sha256=source_sha256,
                )
        for requirement in requirements:
            if not isinstance(requirement, Mapping):
                continue
            target = requirement.get("superseded_by")
            subject_node = requirement_nodes.get(str(requirement.get("id")))
            target_node = requirement_nodes.get(str(target)) if target else None
            if subject_node and target_node:
                builder.edge(
                    subject_node,
                    "superseded_by",
                    target_node,
                    source_sha256=source_sha256,
                    status="proposed",
                    confidence=_CONFIDENCE.get(str(requirement.get("confidence")), 0.4),
                )
    if isinstance(review, Mapping):
        review_node, review_source, _review_stale = _add_review(
            builder,
            review,
            goal_id=goal_id_value,
            goal_node=goal_node,
            current_snapshot=current_snapshot,
            is_latest=True,
        )
        builder.edge(audit_node, "resulted_in", review_node, source_sha256=source_sha256)
        builder.edge(review_node, "reviews", audit_node, source_sha256=review_source)
        if isinstance(requirements, list):
            for requirement in requirements:
                if not isinstance(requirement, Mapping) or not isinstance(requirement.get("review"), Mapping):
                    continue
                assessed_requirement = requirement_nodes.get(str(requirement.get("id")))
                if assessed_requirement:
                    builder.edge(
                        review_node,
                        "assesses",
                        assessed_requirement,
                        source_sha256=review_source,
                    )


def _add_gate_receipt(
    builder: _GraphBuilder,
    receipt: Mapping[str, Any],
    workspace_node: str,
    *,
    current_snapshot: WorkspaceSnapshot | None,
) -> None:
    session_id = receipt.get("session_sha256")
    record_id = (
        f"session-sha256:{session_id}"
        if isinstance(session_id, str) and session_id
        else "latest"
    )
    source_sha256 = builder.source(
        receipt,
        record_id=record_id,
        declared_sha256=str(receipt.get("receipt_sha256")),
        integrity="verified",
    )
    receipt_node = _stable_identifier("gate", source_sha256)
    evidence = receipt.get("evidence")
    workspace_state = evidence.get("workspace_state") if isinstance(evidence, Mapping) else None
    stale = _snapshot_stale(workspace_state, current_snapshot)
    original_verdict = str(receipt.get("verdict", "unknown"))
    builder.node(
        receipt_node,
        "gate_receipt",
        status="stale" if stale else original_verdict,
        created_at=str(receipt.get("created_at")) if receipt.get("created_at") else None,
        properties={
            "reason_codes": list(receipt.get("reason_codes", [])),
            "missing_check_ids": list(receipt.get("missing_check_ids", [])),
            "successful_check_ids": (
                list(evidence.get("successful_check_ids", []))
                if isinstance(evidence, Mapping)
                else []
            ),
            "policy_sha256": receipt.get("policy_sha256"),
            "evidence_cycle_sha256": receipt.get("evidence_cycle_sha256"),
            "retry_count": receipt.get("retry_count"),
            "original_verdict": original_verdict,
            "stale": stale,
        },
    )
    builder.edge(receipt_node, "scoped_to", workspace_node, source_sha256=source_sha256)
    agent_node = _add_agent(builder, receipt.get("agent"))
    if agent_node:
        builder.edge(receipt_node, "performed_by", agent_node, source_sha256=source_sha256)
    snapshot = _add_snapshot(builder, workspace_state, source_sha256=source_sha256)
    if snapshot:
        builder.edge(receipt_node, "bound_to", snapshot, source_sha256=source_sha256)
    if stale and current_snapshot is not None and current_snapshot.sha256 is not None:
        builder.edge(
            receipt_node,
            "invalidated_by",
            _stable_identifier("snapshot", current_snapshot.sha256),
            source_sha256=source_sha256,
        )


def _add_gate_history(
    builder: _GraphBuilder,
    workspace: Path,
    workspace_node: str,
    *,
    state_root: str | Path | None,
    current_snapshot: WorkspaceSnapshot | None,
) -> None:
    for ledger_path in discover_evidence_ledgers(workspace, root=state_root, maximum=1000):
        events, _ledger_sha256 = load_evidence_ledger(ledger_path)
        previous_gate_node: str | None = None
        for event in events:
            if event.get("event_type") != "gate_decision":
                continue
            data = event.get("data")
            if not isinstance(data, Mapping):
                continue
            entry_sha256 = str(event.get("entry_sha256"))
            source_sha256 = builder.source(
                event,
                record_id=entry_sha256,
                declared_sha256=entry_sha256,
                integrity="verified",
            )
            gate_node = _stable_identifier("gate-event", entry_sha256)
            snapshot_sha256 = data.get("workspace_state_sha256")
            stale = (
                isinstance(snapshot_sha256, str)
                and current_snapshot is not None
                and current_snapshot.complete
                and current_snapshot.sha256 is not None
                and snapshot_sha256 != current_snapshot.sha256
            )
            original_verdict = str(data.get("verdict", "unknown"))
            builder.node(
                gate_node,
                "gate_event",
                status="stale" if stale else original_verdict,
                created_at=str(event.get("recorded_at")) if event.get("recorded_at") else None,
                properties={
                    "sequence": event.get("sequence"),
                    "session_sha256": event.get("session_sha256"),
                    "policy_sha256": data.get("policy_sha256"),
                    "evidence_cycle_sha256": data.get("cycle_sha256"),
                    "missing_check_ids": list(data.get("missing_check_ids", [])),
                    "reason_codes": list(data.get("reason_codes", [])),
                    "original_verdict": original_verdict,
                    "stale": stale,
                },
            )
            builder.edge(gate_node, "scoped_to", workspace_node, source_sha256=source_sha256)
            agent_node = _add_agent(builder, event.get("agent"))
            if agent_node:
                builder.edge(gate_node, "performed_by", agent_node, source_sha256=source_sha256)
            if isinstance(snapshot_sha256, str):
                snapshot_node = _stable_identifier("snapshot", snapshot_sha256)
                builder.node(
                    snapshot_node,
                    "workspace_snapshot",
                    status="historical",
                    properties={"sha256": snapshot_sha256, "complete": None},
                )
                builder.edge(gate_node, "bound_to", snapshot_node, source_sha256=source_sha256)
            if previous_gate_node is not None:
                builder.edge(
                    gate_node,
                    "preceded_by",
                    previous_gate_node,
                    source_sha256=source_sha256,
                )
            previous_gate_node = gate_node
            if stale and current_snapshot is not None and current_snapshot.sha256 is not None:
                builder.edge(
                    gate_node,
                    "invalidated_by",
                    _stable_identifier("snapshot", current_snapshot.sha256),
                    source_sha256=source_sha256,
                )


def _add_ci_receipt(
    builder: _GraphBuilder,
    receipt: Mapping[str, Any],
    workspace_node: str,
    *,
    current_head: str | None,
    current_snapshot: WorkspaceSnapshot | None,
) -> None:
    receipt_sha256 = str(receipt.get("receipt_sha256"))
    source_sha256 = builder.source(
        receipt,
        record_id=receipt_sha256,
        declared_sha256=receipt_sha256,
        integrity="verified",
    )
    stale = current_head is not None and receipt.get("commit_sha") != current_head
    receipt_node = _stable_identifier("ci", receipt_sha256)
    builder.node(
        receipt_node,
        "ci_receipt",
        status="stale" if stale else "verified",
        created_at=str(receipt.get("verified_at")) if receipt.get("verified_at") else None,
        properties={
            "provider": receipt.get("provider"),
            "verification_kind": receipt.get("verification_kind"),
            "successful_check_ids": list(receipt.get("successful_check_ids", [])),
            "expires_at": receipt.get("expires_at"),
            "stale": stale,
        },
    )
    builder.edge(receipt_node, "scoped_to", workspace_node, source_sha256=source_sha256)
    if stale and current_snapshot is not None and current_snapshot.sha256 is not None:
        builder.edge(
            receipt_node,
            "invalidated_by",
            _stable_identifier("snapshot", current_snapshot.sha256),
            source_sha256=source_sha256,
        )


def build_forensics_ontology(
    workspaces: Sequence[str | Path],
    *,
    state_root: str | Path | None = None,
    audit_paths: Sequence[str | Path] = (),
    include_content: bool = False,
    show_paths: bool = False,
) -> dict[str, Any]:
    """Build a privacy-preserving current-state graph from SessionSleuth evidence."""

    if not 1 <= len(workspaces) <= MAX_ONTOLOGY_WORKSPACES:
        raise OntologyError(
            "invalid_ontology_workspaces",
            f"ontology requires 1-{MAX_ONTOLOGY_WORKSPACES} workspaces",
        )
    roots: list[Path] = []
    seen: set[Path] = set()
    for workspace in workspaces:
        root = resolve_workspace(workspace)
        if root not in seen:
            roots.append(root)
            seen.add(root)
    builder = _GraphBuilder(include_content=include_content, show_paths=show_paths)
    workspace_nodes: dict[str, str] = {}
    unverified_gate_receipts_omitted = 0
    staleness_evaluated_workspaces = 0
    for root in roots:
        locator = workspace_locator_sha256(root)
        workspace_node = _stable_identifier("workspace", locator)
        workspace_nodes[locator] = workspace_node
        properties: dict[str, Any] = {"locator_sha256": locator}
        if show_paths:
            properties["path"] = str(root)
        builder.node(
            workspace_node,
            "workspace",
            status="active",
            content=str(root) if show_paths else None,
            label=root.name if show_paths else None,
            properties=properties,
        )
        try:
            current_snapshot = workspace_snapshot(
                root,
                command_timeout_seconds=180,
                allow_filesystem=True,
            )
        except ValueError:
            current_snapshot = None
        if (
            current_snapshot is not None
            and current_snapshot.complete
            and current_snapshot.sha256 is not None
        ):
            staleness_evaluated_workspaces += 1
            current_document = {
                "schema": "sessionsleuth.workspace-snapshot.v1",
                "workspace_locator_sha256": locator,
                "snapshot": current_snapshot.to_dict(),
            }
            current_source = builder.source(
                current_document,
                record_id=f"current:{locator}",
                declared_sha256=None,
                integrity="schema_checked",
            )
            current_node = _add_snapshot(
                builder,
                current_snapshot.to_dict(),
                source_sha256=current_source,
            )
            if current_node:
                builder.set_status(current_node, "current")
                builder.edge(
                    current_node,
                    "current_for",
                    workspace_node,
                    source_sha256=current_source,
                )
        inbox = delegation_inbox(root, state_root=state_root)
        items = inbox.get("items")
        if isinstance(items, list):
            for item in items:
                if isinstance(item, Mapping) and isinstance(item.get("goal_id"), str):
                    _add_goal_state(
                        builder,
                        root,
                        workspace_node,
                        str(item["goal_id"]),
                        str(item.get("status", "pending")),
                        state_root=state_root,
                        current_snapshot=current_snapshot,
                    )
        for audit in discover_session_audits(root, state_root=state_root):
            _add_session_audit(
                builder,
                audit,
                workspace_node,
                current_snapshot=current_snapshot,
            )
        for receipt in discover_gate_receipts(root, root=state_root):
            if gate_receipt_integrity(receipt) == "verified":
                _add_gate_receipt(
                    builder,
                    receipt,
                    workspace_node,
                    current_snapshot=current_snapshot,
                )
            else:
                unverified_gate_receipts_omitted += 1
        _add_gate_history(
            builder,
            root,
            workspace_node,
            state_root=state_root,
            current_snapshot=current_snapshot,
        )
        current_head = git_head(root)
        for ci_receipt in discover_ci_receipts(root, state_root=state_root):
            _add_ci_receipt(
                builder,
                ci_receipt,
                workspace_node,
                current_head=current_head,
                current_snapshot=current_snapshot,
            )
    for audit_path in audit_paths:
        audit = load_session_audit(audit_path)
        locator = str(audit.get("workspace_locator_sha256"))
        selected_workspace_node = workspace_nodes.get(locator)
        if selected_workspace_node is None:
            raise OntologyError(
                "unscoped_session_audit",
                "an explicit session audit is not bound to a selected workspace",
            )
        selected_root = next(
            root
            for root in roots
            if workspace_locator_sha256(root) == locator
        )
        try:
            selected_snapshot = workspace_snapshot(
                selected_root,
                command_timeout_seconds=180,
                allow_filesystem=True,
            )
        except ValueError:
            selected_snapshot = None
        _add_session_audit(
            builder,
            audit,
            selected_workspace_node,
            current_snapshot=selected_snapshot,
        )
    nodes = sorted(builder.nodes.values(), key=lambda item: str(item["id"]))
    edges = sorted(builder.edges.values(), key=lambda item: str(item["id"]))
    sources = sorted(builder.sources.values(), key=lambda item: str(item["content_sha256"]))
    graph: dict[str, Any] = {
        "schema": ONTOLOGY_SCHEMA,
        "generated_at": _utc_now(),
        "graph_sha256": "",
        "scope": {
            "workspace_count": len(roots),
            "content_disclosure": include_content,
            "path_disclosure": show_paths,
            "historical_completeness": "all-retained-session-audits-reviews-gate-events-and-receipts",
            "semantic_verdict_is_ground_truth": False,
            "unverified_gate_receipts_omitted": unverified_gate_receipts_omitted,
            "staleness_evaluated_workspaces": staleness_evaluated_workspaces,
        },
        "vocabulary": {
            "namespace": "urn:sessionsleuth:ontology:v1:",
            "classes": [
                {"id": identifier, "description": description}
                for identifier, description in _CLASSES
            ],
            "predicates": [
                {
                    "id": identifier,
                    "domain": list(domain),
                    "range": list(range_),
                    "description": description,
                }
                for identifier, domain, range_, description in _PREDICATES
            ],
        },
        "nodes": nodes,
        "edges": edges,
        "source_documents": sources,
        "counts": {
            "nodes": len(nodes),
            "edges": len(edges),
            "source_documents": len(sources),
            "open_requirements": sum(
                1
                for node in nodes
                if node["type"] == "requirement" and node["status"] in _OPEN_REQUIREMENT_STATUSES
            ),
            "stale_nodes": sum(1 for node in nodes if node["status"] == "stale"),
            "historical_reviews": sum(
                1 for node in nodes if node["type"] == "review"
            ),
            "historical_gate_events": sum(
                1 for node in nodes if node["type"] == "gate_event"
            ),
        },
    }
    graph["graph_sha256"] = _graph_digest(graph)
    return graph


def validate_forensics_ontology(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an in-memory ontology graph and its canonical digest."""

    if value.get("schema") != ONTOLOGY_SCHEMA:
        raise OntologyError("invalid_ontology", "ontology graph schema is unsupported")
    if value.get("graph_sha256") != _graph_digest(value):
        raise OntologyError("invalid_ontology", "ontology graph digest verification failed")
    nodes = value.get("nodes")
    edges = value.get("edges")
    if (
        not isinstance(nodes, list)
        or len(nodes) > MAX_ONTOLOGY_NODES
        or not isinstance(edges, list)
        or len(edges) > MAX_ONTOLOGY_EDGES
    ):
        raise OntologyError("invalid_ontology", "ontology graph values are invalid")
    return dict(value)


def load_forensics_ontology(path: str | Path) -> dict[str, Any]:
    candidate = Path(path).expanduser()
    try:
        metadata = candidate.lstat()
    except OSError as exc:
        raise OntologyError("ontology_not_found", "ontology graph was not found") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise OntologyError("unsafe_ontology", "ontology graph must be a regular file")
    try:
        value = read_bounded_json(candidate, maximum=MAX_ONTOLOGY_BYTES)
    except ValueError as exc:
        raise OntologyError("invalid_ontology", "ontology graph could not be read safely") from exc
    return validate_forensics_ontology(value)


def query_forensics_ontology(
    graph: Mapping[str, Any],
    *,
    node_types: Sequence[str] = (),
    statuses: Sequence[str] = (),
    predicates: Sequence[str] = (),
    related_to: str | None = None,
    open_requirements: bool = False,
    stale_only: bool = False,
    since: str | None = None,
    reverification_plan: bool = False,
) -> dict[str, Any]:
    nodes_value = graph.get("nodes")
    edges_value = graph.get("edges")
    if not isinstance(nodes_value, list) or not isinstance(edges_value, list):
        raise OntologyError("invalid_ontology", "ontology graph values are invalid")
    nodes = {
        str(node["id"]): dict(node)
        for node in nodes_value
        if isinstance(node, Mapping) and isinstance(node.get("id"), str)
    }
    edges = [dict(edge) for edge in edges_value if isinstance(edge, Mapping)]
    superseded_evidence_ids = {
        str(edge.get("object"))
        for edge in edges
        if edge.get("predicate") == "preceded_by"
        and isinstance(edge.get("object"), str)
    }
    actionable_stale_ids = {
        identifier
        for identifier, node in nodes.items()
        if node.get("status") == "stale"
        and identifier not in superseded_evidence_ids
    }
    type_filter = set(node_types)
    status_filter = set(statuses)
    predicate_filter = set(predicates)
    since_time: datetime | None = None
    if since is not None:
        try:
            since_time = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError as exc:
            raise OntologyError(
                "invalid_ontology_time",
                "ontology --since must be an ISO-8601 timestamp",
            ) from exc
        if since_time.tzinfo is None:
            since_time = since_time.replace(tzinfo=timezone.utc)
    filters_active = bool(
        type_filter
        or status_filter
        or predicate_filter
        or related_to
        or open_requirements
        or stale_only
        or since_time
        or reverification_plan
    )
    node_filters_active = bool(
        type_filter
        or status_filter
        or related_to
        or open_requirements
        or stale_only
        or since_time
        or reverification_plan
    )
    selected: set[str] = set(nodes) if not filters_active else set()
    if type_filter or status_filter or open_requirements or stale_only or since_time or reverification_plan:
        for identifier, node in nodes.items():
            if type_filter and node.get("type") not in type_filter:
                continue
            if status_filter and node.get("status") not in status_filter:
                continue
            if open_requirements and not (
                node.get("type") == "requirement" and node.get("status") in _OPEN_REQUIREMENT_STATUSES
            ):
                continue
            if stale_only and node.get("status") != "stale":
                continue
            if reverification_plan and identifier not in actionable_stale_ids:
                continue
            if since_time is not None:
                created_at = node.get("created_at")
                if not isinstance(created_at, str):
                    continue
                try:
                    created_time = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                except ValueError:
                    continue
                if created_time.tzinfo is None:
                    created_time = created_time.replace(tzinfo=timezone.utc)
                if created_time < since_time:
                    continue
            selected.add(identifier)
    if related_to:
        if related_to not in nodes:
            raise OntologyError("ontology_node_not_found", "related ontology node was not found")
        selected.add(related_to)
    selected_edges: list[dict[str, Any]] = []
    for edge in edges:
        subject = str(edge.get("subject"))
        object_ = str(edge.get("object"))
        predicate_match = not predicate_filter or edge.get("predicate") in predicate_filter
        relation_match = related_to is None or related_to in {subject, object_}
        node_match = (
            not node_filters_active or subject in selected or object_ in selected
        )
        if predicate_match and relation_match and node_match:
            selected_edges.append(edge)
            selected.update((subject, object_))
    selected_nodes = sorted(
        (nodes[identifier] for identifier in selected if identifier in nodes),
        key=lambda item: str(item["id"]),
    )
    selected_edges.sort(key=lambda item: str(item.get("id")))
    query = {
        "node_types": sorted(type_filter),
        "statuses": sorted(status_filter),
        "predicates": sorted(predicate_filter),
        "related_to": related_to,
        "open_requirements": open_requirements,
        "stale_only": stale_only,
        "since": since,
        "reverification_plan": reverification_plan,
    }
    result: dict[str, Any] = {
        "schema": QUERY_SCHEMA,
        "generated_at": _utc_now(),
        "source_graph_sha256": graph.get("graph_sha256"),
        "query": query,
        "nodes": selected_nodes,
        "edges": selected_edges,
        "counts": {
            "nodes": len(selected_nodes),
            "edges": len(selected_edges),
            "stale_nodes": sum(1 for node in selected_nodes if node.get("status") == "stale"),
        },
    }
    if reverification_plan:
        stale_nodes = [
            node
            for node in selected_nodes
            if str(node.get("id")) in actionable_stale_ids
        ]
        check_ids: set[str] = set()
        for node in stale_nodes:
            properties = node.get("properties")
            if not isinstance(properties, Mapping):
                continue
            for field in ("successful_check_ids", "missing_check_ids"):
                values = properties.get(field)
                if isinstance(values, list):
                    check_ids.update(str(value) for value in values)
        result["reverification"] = {
            "required": bool(stale_nodes),
            "requirement_ids": sorted(
                str(node["id"]) for node in stale_nodes if node.get("type") == "requirement"
            ),
            "review_ids": sorted(
                str(node["id"]) for node in stale_nodes if node.get("type") == "review"
            ),
            "gate_evidence_ids": sorted(
                str(node["id"])
                for node in stale_nodes
                if node.get("type") in {"gate_receipt", "gate_event", "ci_receipt"}
            ),
            "check_ids": sorted(check_ids),
            "reason_codes": ["workspace_snapshot_changed"] if stale_nodes else [],
        }
    return result


def render_ontology_text(value: Mapping[str, Any]) -> str:
    counts = value.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    lines = [
        "SessionSleuth agent-forensics ontology",
        f"Graph SHA-256: {value.get('graph_sha256')}",
        f"Nodes: {counts.get('nodes', 0)}",
        f"Edges: {counts.get('edges', 0)}",
        f"Open requirements: {counts.get('open_requirements', 0)}",
        f"Stale nodes: {counts.get('stale_nodes', 0)}",
    ]
    return "\n".join(lines) + "\n"


def render_ontology_query_text(value: Mapping[str, Any]) -> str:
    counts = value.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    lines = [
        "SessionSleuth ontology query",
        f"Source graph: {value.get('source_graph_sha256')}",
        f"Nodes: {counts.get('nodes', 0)} | Edges: {counts.get('edges', 0)}",
        f"Stale nodes: {counts.get('stale_nodes', 0)}",
    ]
    nodes = value.get("nodes")
    if isinstance(nodes, list):
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            label = node.get("label") or node.get("content") or node.get("content_sha256") or "no-content"
            lines.append(
                f"[{str(node.get('type', 'unknown')).upper()} / "
                f"{str(node.get('status', 'unknown')).upper()}] {node.get('id')} {label}"
            )
    return "\n".join(lines) + "\n"
