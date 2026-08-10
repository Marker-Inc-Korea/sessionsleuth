"""Counterfactual replay for privacy-minimized completion-gate ledgers."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .gate_policy import GatePolicy, normalized_command_argv
from .gate_state import (
    MAX_EVENT_BYTES,
    MAX_LEDGER_BYTES,
    WorkspaceSnapshot,
    load_evidence_ledger,
)
from .hooks import (
    evaluate_gate_events,
    evaluate_session_audit_events,
    gate_cycle_digest,
    session_audit_evidence_fields,
)

POLICY_REPLAY_SCHEMA = "sessionsleuth.gate-policy-replay.v1"
MAX_REPLAY_LEDGERS = 64
MAX_REPLAY_WORK_UNITS = 2_000_000
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_VERDICTS = ("pass", "advisory", "block", "needs_review")
_PATH_CONTRACT_DOMAIN = b"sessionsleuth-policy-replay-path-contract-v1\0"
_COMMAND_CONTRACT_DOMAIN = b"sessionsleuth-policy-replay-command-contract-v1\0"


class PolicyReplayError(ValueError):
    """A replay input or workload cannot be evaluated safely."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class _ReplayState:
    cycle_sha256: str | None = None
    retry_count: int = 0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _contract_digest(value: object, domain: bytes) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(domain + encoded).hexdigest()


def _path_contract(policy: GatePolicy) -> list[Any]:
    checks = sorted(
        (
            item.check_id,
            sorted(item.paths),
        )
        for item in policy.checks
        if item.required
    )
    return [sorted(policy.allow_unverified_paths), checks]


def _command_contract(policy: GatePolicy) -> list[Any]:
    return sorted(
        (
            item.check_id,
            list(normalized_command_argv(item.command)),
        )
        for item in policy.checks
        if item.required
    )


def _policy_delta(baseline: GatePolicy, candidate: GatePolicy) -> dict[str, Any]:
    baseline_paths = _path_contract(baseline)
    candidate_paths = _path_contract(candidate)
    baseline_commands = _command_contract(baseline)
    candidate_commands = _command_contract(candidate)
    baseline_ids = sorted(baseline.check_commands())
    candidate_ids = sorted(candidate.check_commands())
    path_changed = baseline_paths != candidate_paths
    command_changed = baseline_commands != candidate_commands
    reasons: list[str] = []
    if path_changed:
        reasons.append("path_mapping_not_replayable")
    if command_changed:
        reasons.append("command_mapping_not_replayable")
    session_audit_enabled = (
        baseline.session_audit.enabled or candidate.session_audit.enabled
    )
    if session_audit_enabled:
        reasons.append("session_audit_not_replayable")
    return {
        "baseline_mode": baseline.mode,
        "candidate_mode": candidate.mode,
        "mode_changed": baseline.mode != candidate.mode,
        "baseline_max_retries": baseline.max_retries,
        "candidate_max_retries": candidate.max_retries,
        "max_retries_changed": baseline.max_retries != candidate.max_retries,
        "baseline_session_audit_mode": baseline.session_audit.mode,
        "candidate_session_audit_mode": candidate.session_audit.mode,
        "session_audit_changed": baseline.session_audit != candidate.session_audit,
        "required_check_ids_changed": baseline_ids != candidate_ids,
        "path_mapping_changed": path_changed,
        "command_mapping_changed": command_changed,
        "baseline_path_contract_sha256": _contract_digest(
            baseline_paths,
            _PATH_CONTRACT_DOMAIN,
        ),
        "candidate_path_contract_sha256": _contract_digest(
            candidate_paths,
            _PATH_CONTRACT_DOMAIN,
        ),
        "baseline_command_contract_sha256": _contract_digest(
            baseline_commands,
            _COMMAND_CONTRACT_DOMAIN,
        ),
        "candidate_command_contract_sha256": _contract_digest(
            candidate_commands,
            _COMMAND_CONTRACT_DOMAIN,
        ),
        "replayability": "indeterminate" if reasons else "exact",
        "reason_codes": reasons,
    }


def _retarget_events(
    events: Sequence[Mapping[str, Any]],
    *,
    baseline_sha256: str,
    candidate_sha256: str,
) -> tuple[dict[str, Any], ...]:
    transformed: list[dict[str, Any]] = []
    for event in events:
        copied = dict(event)
        raw_data = event.get("data")
        if isinstance(raw_data, Mapping):
            data = dict(raw_data)
            if data.get("policy_sha256") == baseline_sha256:
                data["policy_sha256"] = candidate_sha256
            copied["data"] = data
        transformed.append(copied)
    return tuple(transformed)


def _snapshot_for_decision(data: Mapping[str, Any]) -> WorkspaceSnapshot | None:
    digest = data.get("workspace_state_sha256")
    if digest is None:
        return WorkspaceSnapshot("unavailable", None, False, None)
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
        return None
    return WorkspaceSnapshot("replay", digest, True, None)


def _predict_verdict(
    policy: GatePolicy,
    *,
    reasons: tuple[str, ...],
    cycle_sha256: str,
    previous: _ReplayState,
) -> tuple[str, int, _ReplayState]:
    if not reasons:
        verdict = "pass"
        retry_count = 0
    elif policy.mode == "advisory":
        verdict = "advisory"
        retry_count = 0
    else:
        prior_count = (
            previous.retry_count
            if previous.cycle_sha256 == cycle_sha256
            else 0
        )
        retry_count = prior_count + 1
        verdict = "block" if retry_count <= policy.max_retries else "needs_review"
    return verdict, retry_count, _ReplayState(cycle_sha256, retry_count)


def _string_tuple(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return None
    return tuple(value)


def _observed_decision(data: Mapping[str, Any]) -> dict[str, Any] | None:
    verdict = data.get("verdict")
    reasons = _string_tuple(data.get("reason_codes"))
    missing = _string_tuple(data.get("missing_check_ids"))
    retry_count = data.get("retry_count")
    cycle_sha256 = data.get("cycle_sha256")
    policy_sha256 = data.get("policy_sha256")
    if (
        verdict not in _VERDICTS
        or reasons is None
        or missing is None
        or not isinstance(retry_count, int)
        or isinstance(retry_count, bool)
        or retry_count < 0
        or not isinstance(cycle_sha256, str)
        or not _DIGEST_RE.fullmatch(cycle_sha256)
        or not isinstance(policy_sha256, str)
        or not _DIGEST_RE.fullmatch(policy_sha256)
    ):
        return None
    return {
        "verdict": verdict,
        "reason_codes": reasons,
        "missing_check_ids": missing,
        "retry_count": retry_count,
        "cycle_sha256": cycle_sha256,
        "policy_sha256": policy_sha256,
    }


def _decision_result(
    *,
    sequence: int,
    observed: dict[str, Any] | None,
    status: str,
    reason_codes: Sequence[str],
    candidate_verdict: str | None = None,
    candidate_reasons: tuple[str, ...] | None = None,
    candidate_missing: tuple[str, ...] | None = None,
    candidate_retry_count: int | None = None,
) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "status": status,
        "reason_codes": list(dict.fromkeys(reason_codes)),
        "observed_verdict": observed["verdict"] if observed is not None else None,
        "candidate_verdict": candidate_verdict,
        "observed_reason_codes": (
            list(observed["reason_codes"]) if observed is not None else []
        ),
        "candidate_reason_codes": (
            list(candidate_reasons) if candidate_reasons is not None else None
        ),
        "observed_missing_check_ids": (
            list(observed["missing_check_ids"]) if observed is not None else []
        ),
        "candidate_missing_check_ids": (
            list(candidate_missing) if candidate_missing is not None else None
        ),
        "observed_retry_count": (
            observed["retry_count"] if observed is not None else None
        ),
        "candidate_retry_count": candidate_retry_count,
    }


def _replay_ledger(
    events: tuple[dict[str, Any], ...],
    *,
    ledger_sha256: str,
    baseline: GatePolicy,
    candidate: GatePolicy,
    policy_delta: Mapping[str, Any],
    work_budget: int,
) -> tuple[dict[str, Any], int]:
    if not events:
        raise PolicyReplayError("empty_ledger", "policy replay needs a non-empty ledger")
    first = events[0]
    decision_indices = [
        index
        for index, event in enumerate(events)
        if event.get("event_type") == "gate_decision"
    ]
    replayable = policy_delta.get("replayability") == "exact"
    work_units = 2 * sum(decision_indices) if replayable else 0
    if work_units > work_budget:
        raise PolicyReplayError(
            "replay_work_limit",
            "policy replay exceeds the bounded evaluation workload",
        )
    transformed = _retarget_events(
        events,
        baseline_sha256=baseline.sha256,
        candidate_sha256=candidate.sha256,
    )
    baseline_state = _ReplayState()
    candidate_state = _ReplayState()
    prior_unreplayable = False
    decisions: list[dict[str, Any]] = []
    for index in decision_indices:
        event = events[index]
        sequence = event.get("sequence")
        if not isinstance(sequence, int):
            raise PolicyReplayError(
                "invalid_gate_decision",
                "gate decision sequence is invalid",
            )
        data = event.get("data")
        observed = _observed_decision(data) if isinstance(data, Mapping) else None
        snapshot = _snapshot_for_decision(data) if isinstance(data, Mapping) else None
        replay_reasons = list(policy_delta.get("reason_codes", ()))
        if observed is None or snapshot is None:
            replay_reasons.append("invalid_gate_decision_contract")
        elif observed["policy_sha256"] != baseline.sha256:
            replay_reasons.append("baseline_policy_mismatch")
        if not replayable or replay_reasons:
            decisions.append(
                _decision_result(
                    sequence=sequence,
                    observed=observed,
                    status="indeterminate",
                    reason_codes=replay_reasons,
                )
            )
            prior_unreplayable = True
            continue
        if observed is None or snapshot is None:
            raise PolicyReplayError(
                "invalid_gate_decision",
                "gate decision could not be normalized",
            )
        baseline_reasons, baseline_missing, baseline_evidence, _head = (
            evaluate_gate_events(
                events[:index],
                policy=baseline,
                current=snapshot,
            )
        )
        baseline_evidence.update(
            session_audit_evidence_fields(
                evaluate_session_audit_events(
                    events[:index],
                    policy=baseline,
                )
            )
        )
        baseline_cycle = gate_cycle_digest(
            policy=baseline,
            reasons=baseline_reasons,
            missing=baseline_missing,
            evidence=baseline_evidence,
            snapshot=snapshot,
        )
        baseline_verdict, baseline_retry, baseline_state = _predict_verdict(
            baseline,
            reasons=baseline_reasons,
            cycle_sha256=baseline_cycle,
            previous=baseline_state,
        )
        reproduced = (
            observed["verdict"] == baseline_verdict
            and observed["reason_codes"] == baseline_reasons
            and observed["missing_check_ids"] == baseline_missing
            and observed["retry_count"] == baseline_retry
            and observed["cycle_sha256"] == baseline_cycle
        )
        if not reproduced:
            replay_reasons.append("baseline_decision_not_reproducible")
        if prior_unreplayable:
            replay_reasons.append("prior_decision_not_replayable")
        if replay_reasons:
            decisions.append(
                _decision_result(
                    sequence=sequence,
                    observed=observed,
                    status="indeterminate",
                    reason_codes=replay_reasons,
                )
            )
            prior_unreplayable = True
            continue
        candidate_reasons, candidate_missing, candidate_evidence, _head = (
            evaluate_gate_events(
                transformed[:index],
                policy=candidate,
                current=snapshot,
            )
        )
        candidate_evidence.update(
            session_audit_evidence_fields(
                evaluate_session_audit_events(
                    transformed[:index],
                    policy=candidate,
                )
            )
        )
        candidate_cycle = gate_cycle_digest(
            policy=candidate,
            reasons=candidate_reasons,
            missing=candidate_missing,
            evidence=candidate_evidence,
            snapshot=snapshot,
        )
        candidate_verdict, candidate_retry, candidate_state = _predict_verdict(
            candidate,
            reasons=candidate_reasons,
            cycle_sha256=candidate_cycle,
            previous=candidate_state,
        )
        changed = (
            candidate_verdict != observed["verdict"]
            or candidate_reasons != observed["reason_codes"]
            or candidate_missing != observed["missing_check_ids"]
            or candidate_retry != observed["retry_count"]
        )
        decisions.append(
            _decision_result(
                sequence=sequence,
                observed=observed,
                status="changed" if changed else "unchanged",
                reason_codes=("candidate_decision_changed",) if changed else (),
                candidate_verdict=candidate_verdict,
                candidate_reasons=candidate_reasons,
                candidate_missing=candidate_missing,
                candidate_retry_count=candidate_retry,
            )
        )
    statuses = [str(item["status"]) for item in decisions]
    if "indeterminate" in statuses:
        status = "indeterminate"
    elif "changed" in statuses:
        status = "changed"
    elif decisions:
        status = "unchanged"
    else:
        status = "no-decisions"
    return (
        {
            "ledger_sha256": ledger_sha256,
            "workspace_sha256": first["workspace_sha256"],
            "session_sha256": first["session_sha256"],
            "agent": first["agent"],
            "event_count": len(events),
            "decision_count": len(decisions),
            "status": status,
            "decisions": decisions,
        },
        work_units,
    )


def replay_gate_policy(
    baseline: GatePolicy,
    candidate: GatePolicy,
    ledger_paths: Sequence[str | Path],
) -> dict[str, Any]:
    """Replay stored decisions without pretending raw-free evidence is reversible."""

    if not ledger_paths or len(ledger_paths) > MAX_REPLAY_LEDGERS:
        raise PolicyReplayError(
            "invalid_replay_ledger_count",
            f"policy replay needs 1 to {MAX_REPLAY_LEDGERS} ledgers",
        )
    policy_delta = _policy_delta(baseline, candidate)
    ledgers: list[dict[str, Any]] = []
    work_units = 0
    for path in ledger_paths:
        events, ledger_sha256 = load_evidence_ledger(path)
        ledger, units = _replay_ledger(
            events,
            ledger_sha256=ledger_sha256,
            baseline=baseline,
            candidate=candidate,
            policy_delta=policy_delta,
            work_budget=MAX_REPLAY_WORK_UNITS - work_units,
        )
        work_units += units
        ledgers.append(ledger)
    decisions = [
        decision
        for ledger in ledgers
        for decision in ledger["decisions"]
        if isinstance(decision, Mapping)
    ]
    observed_counts = {verdict: 0 for verdict in _VERDICTS}
    candidate_counts = {verdict: 0 for verdict in _VERDICTS}
    status_counts = {status: 0 for status in ("unchanged", "changed", "indeterminate")}
    for decision in decisions:
        observed = decision.get("observed_verdict")
        candidate_verdict = decision.get("candidate_verdict")
        status = decision.get("status")
        if observed in observed_counts:
            observed_counts[str(observed)] += 1
        if candidate_verdict in candidate_counts:
            candidate_counts[str(candidate_verdict)] += 1
        if status in status_counts:
            status_counts[str(status)] += 1
    if status_counts["indeterminate"]:
        status = "indeterminate"
    elif status_counts["changed"]:
        status = "changed"
    elif decisions:
        status = "unchanged"
    else:
        status = "no-decisions"
    return {
        "schema": POLICY_REPLAY_SCHEMA,
        "generated_at": _utc_now(),
        "status": status,
        "baseline_policy_sha256": baseline.sha256,
        "candidate_policy_sha256": candidate.sha256,
        "policy_delta": policy_delta,
        "summary": {
            "ledger_count": len(ledgers),
            "no_decision_ledger_count": sum(
                1 for ledger in ledgers if ledger["status"] == "no-decisions"
            ),
            "decision_count": len(decisions),
            "unchanged_decision_count": status_counts["unchanged"],
            "changed_decision_count": status_counts["changed"],
            "indeterminate_decision_count": status_counts["indeterminate"],
            "observed_verdict_counts": observed_counts,
            "candidate_verdict_counts": candidate_counts,
        },
        "ledgers": ledgers,
        "limits": {
            "max_ledgers": MAX_REPLAY_LEDGERS,
            "max_ledger_bytes": MAX_LEDGER_BYTES,
            "max_event_bytes": MAX_EVENT_BYTES,
            "max_work_units": MAX_REPLAY_WORK_UNITS,
            "estimated_work_units": work_units,
        },
        "privacy": {
            "ledger_paths_included": False,
            "raw_paths_included": False,
            "raw_commands_included": False,
        },
        "limitations": [
            "raw_path_and_command_values_are_not_stored",
            "external_ci_receipts_are_not_represented_in_the_event_ledger",
            "indeterminate_results_require_new_evidence_or_a_live_shadow_run",
        ],
    }


def render_policy_replay_text(report: Mapping[str, Any]) -> str:
    """Render a concise operator view without disclosing input paths."""

    summary = report.get("summary")
    delta = report.get("policy_delta")
    if not isinstance(summary, Mapping) or not isinstance(delta, Mapping):
        raise PolicyReplayError("invalid_replay_report", "replay report is incomplete")
    lines = [
        f"Policy replay: {str(report.get('status', 'unknown')).upper()}",
        f"Baseline policy: {report.get('baseline_policy_sha256')}",
        f"Candidate policy: {report.get('candidate_policy_sha256')}",
        f"Replayability: {delta.get('replayability')}",
        (
            "Decisions: "
            f"{summary.get('decision_count')} total, "
            f"{summary.get('changed_decision_count')} changed, "
            f"{summary.get('indeterminate_decision_count')} indeterminate"
        ),
        (
            "Policy delta: "
            f"mode {delta.get('baseline_mode')} -> {delta.get('candidate_mode')}; "
            f"max_retries {delta.get('baseline_max_retries')} -> "
            f"{delta.get('candidate_max_retries')}"
        ),
    ]
    ledgers = report.get("ledgers")
    if isinstance(ledgers, list):
        for ledger in ledgers:
            if not isinstance(ledger, Mapping):
                continue
            digest = str(ledger.get("ledger_sha256", ""))[:12]
            lines.append(
                f"Ledger {digest}: {str(ledger.get('status', 'unknown')).upper()} "
                f"({ledger.get('decision_count')} decisions)"
            )
            decisions = ledger.get("decisions")
            if not isinstance(decisions, list):
                continue
            for decision in decisions:
                if not isinstance(decision, Mapping):
                    continue
                candidate_verdict = decision.get("candidate_verdict") or "?"
                lines.append(
                    f"  seq {decision.get('sequence')}: "
                    f"{decision.get('observed_verdict') or '?'} -> {candidate_verdict} "
                    f"({decision.get('status')})"
                )
                reasons = decision.get("reason_codes")
                if isinstance(reasons, list) and reasons:
                    lines.append(f"    reasons: {', '.join(str(item) for item in reasons)}")
    return "\n".join(lines) + "\n"
