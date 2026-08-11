"""Persistent delegation goals, independent reviews, and follow-up inboxes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .gate_state import (
    WorkspaceCapture,
    WorkspaceSnapshot,
    ensure_private_directory,
    git_head,
    latest_receipt,
    read_bounded_json,
    resolve_workspace,
    state_home,
    workspace_capture,
    workspace_locator_sha256,
    workspace_snapshot,
    write_private_json,
)
from .mutation_monitor import WorkspaceMutationMonitor
from .reviewers import (
    ReviewerError,
    build_review_prompt,
    consensus_reviewer_results,
    detect_worker_agent,
    run_reviewer,
    select_reviewer,
)

GOAL_SCHEMA = "sessionsleuth.delegation-goal.v1"
REVIEW_SCHEMA = "sessionsleuth.delegation-review.v1"
INBOX_SCHEMA = "sessionsleuth.delegation-inbox.v1"
MAX_GOAL_FILE_BYTES = 64 * 1024
MAX_GOAL_STATE_BYTES = 256 * 1024
MAX_REVIEW_STATE_BYTES = 2 * 1024 * 1024
MAX_REPOSITORY_STATUS_BYTES = 256 * 1024
MAX_REPOSITORY_DIFF_BYTES = 768 * 1024
MAX_DELEGATIONS = 1000
MAX_REVIEWS_PER_GOAL = 1000
_REASON_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,127}")


class DelegationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _document_sha256(value: Mapping[str, Any], *, domain: bytes) -> str:
    return hashlib.sha256(domain + _canonical(value)).hexdigest()


def _bounded_text(value: str, name: str, *, maximum: int) -> str:
    normalized = " ".join(value.split()) if name == "title" else value.strip()
    if not normalized or len(normalized) > maximum:
        raise DelegationError("invalid_goal", f"{name} must contain 1-{maximum} characters")
    return normalized


def read_goal_file(path: str | Path) -> str:
    candidate = Path(path).expanduser()
    try:
        metadata = candidate.lstat()
    except OSError as exc:
        raise DelegationError("goal_file_unreadable", "goal file could not be read") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise DelegationError("unsafe_goal_file", "goal file must be a regular non-symlink file")
    if metadata.st_size > MAX_GOAL_FILE_BYTES:
        raise DelegationError("goal_file_too_large", "goal file exceeds 64 KiB")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(candidate, flags)
    except OSError as exc:
        raise DelegationError("goal_file_unreadable", "goal file could not be read safely") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (metadata.st_dev, metadata.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            raise DelegationError("unsafe_goal_file", "goal file changed before it was opened")
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = os.read(descriptor, min(64 * 1024, MAX_GOAL_FILE_BYTES - size + 1))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > MAX_GOAL_FILE_BYTES:
                raise DelegationError("goal_file_too_large", "goal file exceeds 64 KiB")
        after = os.fstat(descriptor)
        if (
            opened.st_size,
            opened.st_mtime_ns,
            opened.st_ctime_ns,
        ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise DelegationError("goal_file_changed", "goal file changed while it was read")
        raw = b"".join(chunks)
    finally:
        os.close(descriptor)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DelegationError("invalid_goal_file", "goal file must be UTF-8") from exc


def _delegation_root(workspace: Path, state_root: str | Path | None) -> Path:
    base = state_home(state_root)
    try:
        base.relative_to(workspace)
    except ValueError:
        pass
    else:
        raise DelegationError(
            "unsafe_state_location",
            "delegation state must be outside the reviewed workspace",
        )
    base = ensure_private_directory(base)
    workspace_state = ensure_private_directory(base / workspace_locator_sha256(workspace))
    return ensure_private_directory(workspace_state / "delegations")


def _goal_directory(
    workspace: Path,
    goal_id: str,
    state_root: str | Path | None,
) -> Path:
    if not goal_id or len(goal_id) > 64 or any(character not in "0123456789abcdef-" for character in goal_id):
        raise DelegationError("invalid_goal_id", "goal ID is invalid")
    return _delegation_root(workspace, state_root) / goal_id


def _derive_title(objective: str) -> str:
    first_line = next((line.strip() for line in objective.splitlines() if line.strip()), objective)
    compact = " ".join(first_line.split())
    return compact if len(compact) <= 120 else compact[:117].rstrip() + "..."


def create_goal(
    workspace: str | Path,
    *,
    objective: str,
    criteria: Sequence[str] = (),
    constraints: Sequence[str] = (),
    title: str | None = None,
    worker_agent: str = "auto",
    state_root: str | Path | None = None,
) -> dict[str, Any]:
    root = resolve_workspace(workspace)
    objective_value = _bounded_text(objective, "objective", maximum=32_000)
    criteria_source = "explicit" if criteria else "goal-only"
    raw_criteria = list(criteria) if criteria else [
        "The current implementation satisfies the delegated objective without material omissions."
    ]
    if len(raw_criteria) > 32 or len(constraints) > 32:
        raise DelegationError("invalid_goal", "at most 32 criteria and constraints are allowed")
    criterion_values = [
        {
            "id": f"C{index}",
            "text": _bounded_text(value, "criterion", maximum=2000),
        }
        for index, value in enumerate(raw_criteria, start=1)
    ]
    constraint_values = [
        _bounded_text(value, "constraint", maximum=2000) for value in constraints
    ]
    if worker_agent == "auto":
        worker_agent = detect_worker_agent()
    if worker_agent in {"claude", "claude-code"}:
        worker_agent = "claude-code"
    if worker_agent not in {"codex", "claude-code", "unknown"}:
        raise DelegationError("invalid_goal", "worker agent must be codex, claude, or unknown")
    goal_id = str(uuid.uuid4())
    document: dict[str, Any] = {
        "schema": GOAL_SCHEMA,
        "goal_id": goal_id,
        "created_at": _utc_now(),
        "workspace_locator_sha256": workspace_locator_sha256(root),
        "title": _bounded_text(title, "title", maximum=160) if title else _derive_title(objective_value),
        "objective": objective_value,
        "criteria_source": criteria_source,
        "criteria": criterion_values,
        "constraints": constraint_values,
        "worker_agent": worker_agent,
    }
    document["goal_sha256"] = _document_sha256(
        document,
        domain=b"sessionsleuth-delegation-goal-v1\0",
    )
    directory = _goal_directory(root, goal_id, state_root)
    try:
        directory.mkdir(mode=0o700, exist_ok=False)
    except OSError as exc:
        raise DelegationError("goal_state_create_failed", "goal state could not be created") from exc
    write_private_json(directory / "goal.json", document)
    return document


def _validate_goal(value: Mapping[str, Any], *, workspace: Path) -> dict[str, Any]:
    if value.get("schema") != GOAL_SCHEMA:
        raise DelegationError("invalid_goal_state", "goal schema is unsupported")
    expected_fields = {
        "schema",
        "goal_id",
        "created_at",
        "workspace_locator_sha256",
        "title",
        "objective",
        "criteria_source",
        "criteria",
        "constraints",
        "worker_agent",
        "goal_sha256",
    }
    if set(value) != expected_fields:
        raise DelegationError("invalid_goal_state", "goal fields are invalid")
    goal_id = value.get("goal_id")
    expected_locator = workspace_locator_sha256(workspace)
    if not isinstance(goal_id, str) or value.get("workspace_locator_sha256") != expected_locator:
        raise DelegationError("invalid_goal_state", "goal workspace binding is invalid")
    try:
        if str(uuid.UUID(goal_id)) != goal_id:
            raise ValueError
    except ValueError as exc:
        raise DelegationError("invalid_goal_state", "goal ID is invalid") from exc
    created_at = value.get("created_at")
    title = value.get("title")
    objective = value.get("objective")
    constraints = value.get("constraints")
    if (
        not isinstance(created_at, str)
        or not created_at
        or len(created_at) > 64
        or not isinstance(title, str)
        or not 0 < len(title) <= 160
        or not isinstance(objective, str)
        or not 0 < len(objective) <= 32_000
        or value.get("criteria_source") not in {"explicit", "goal-only"}
        or value.get("worker_agent") not in {"codex", "claude-code", "unknown"}
        or not isinstance(constraints, list)
        or len(constraints) > 32
        or any(not isinstance(item, str) or not 0 < len(item) <= 2000 for item in constraints)
    ):
        raise DelegationError("invalid_goal_state", "goal values are invalid")
    digest = value.get("goal_sha256")
    body = dict(value)
    body.pop("goal_sha256", None)
    expected_digest = _document_sha256(
        body,
        domain=b"sessionsleuth-delegation-goal-v1\0",
    )
    if digest != expected_digest:
        raise DelegationError("invalid_goal_state", "goal digest verification failed")
    criteria = value.get("criteria")
    if not isinstance(criteria, list) or not criteria or len(criteria) > 32:
        raise DelegationError("invalid_goal_state", "goal criteria are invalid")
    identifiers: set[str] = set()
    for index, item in enumerate(criteria, start=1):
        if not isinstance(item, Mapping) or set(item) != {"id", "text"}:
            raise DelegationError("invalid_goal_state", "goal criterion is invalid")
        criterion_id = item.get("id")
        text = item.get("text")
        if (
            not isinstance(criterion_id, str)
            or not isinstance(text, str)
            or not 0 < len(text) <= 2000
            or criterion_id != f"C{index}"
            or criterion_id in identifiers
        ):
            raise DelegationError("invalid_goal_state", "goal criterion is invalid")
        identifiers.add(criterion_id)
    return dict(value)


def load_goal(
    workspace: str | Path,
    goal_id: str,
    *,
    state_root: str | Path | None = None,
) -> dict[str, Any]:
    root = resolve_workspace(workspace)
    path = _goal_directory(root, goal_id, state_root) / "goal.json"
    try:
        value = read_bounded_json(path, maximum=MAX_GOAL_STATE_BYTES)
    except ValueError as exc:
        raise DelegationError("goal_not_found", "delegation goal was not found or is unsafe") from exc
    goal = _validate_goal(value, workspace=root)
    if goal["goal_id"] != goal_id:
        raise DelegationError("invalid_goal_state", "goal ID does not match its state directory")
    return goal


def _repository_evidence(capture: WorkspaceCapture) -> str:
    paths = [
        item.decode("utf-8", errors="replace")
        for item in capture.untracked_paths.split(b"\0")
        if item
    ]
    prefix = "PATH" if capture.snapshot.kind == "filesystem" else "??"
    path_lines: list[str] = []
    path_bytes = 0
    path_limit = MAX_REPOSITORY_STATUS_BYTES - 2048
    for index, path in enumerate(paths):
        line = f"{prefix} {path}"
        encoded_size = len(line.encode("utf-8")) + 1
        if path_bytes + encoded_size > path_limit:
            path_lines.append(f"... {len(paths) - index} additional paths omitted")
            break
        path_lines.append(line)
        path_bytes += encoded_size
    path_text = "\n".join(path_lines) or "(none)"
    if capture.snapshot.kind == "filesystem":
        evidence = (
            "[workspace mode]\n"
            "Bounded final-state filesystem snapshot. No Git baseline is available, "
            "so assess current goal satisfaction without attributing changes to a "
            "specific session.\n\n"
            f"[workspace path inventory]\n{path_text}"
        )
        if len(evidence.encode("utf-8")) > MAX_REPOSITORY_STATUS_BYTES:
            raise DelegationError(
                "review_evidence_too_large",
                "filesystem review evidence exceeds its bound",
            )
        return evidence
    if len(capture.tracked_diff) > MAX_REPOSITORY_DIFF_BYTES:
        diff_text = (
            "Tracked diff exceeded the bounded inline evidence size. Inspect the "
            "repository with read-only tools and use indeterminate when omitted "
            "changes are material."
        )
    else:
        diff_text = capture.tracked_diff.decode("utf-8", errors="replace") or "(none)"
    evidence = f"[untracked paths]\n{path_text}\n\n[tracked diff]\n{diff_text}"
    if len(evidence.encode("utf-8")) > MAX_REPOSITORY_STATUS_BYTES + MAX_REPOSITORY_DIFF_BYTES:
        raise DelegationError("review_evidence_too_large", "review evidence exceeds its bound")
    return evidence


def _gate_evidence(
    workspace: Path,
    snapshot: WorkspaceSnapshot,
    state_root: str | Path | None,
) -> dict[str, Any]:
    receipt = latest_receipt(workspace, root=state_root)
    if receipt is None:
        return {"available": False, "reason": "no_gate_receipt"}
    evidence = receipt.get("evidence")
    if not isinstance(evidence, Mapping):
        return {"available": False, "reason": "gate_receipt_evidence_invalid"}
    workspace_state = evidence.get("workspace_state")
    if not isinstance(workspace_state, Mapping) or workspace_state.get("sha256") != snapshot.sha256:
        return {"available": False, "reason": "gate_receipt_not_bound_to_current_state"}
    return {
        "available": True,
        "verdict": receipt.get("verdict"),
        "reason_codes": receipt.get("reason_codes", []),
        "missing_check_ids": receipt.get("missing_check_ids", []),
        "successful_validation_count": evidence.get("successful_validation_count"),
        "successful_check_ids": evidence.get("successful_check_ids", []),
        "security_observation_codes": evidence.get("security_observation_codes", []),
        "receipt_sha256": receipt.get("receipt_sha256"),
    }


def _snapshot_document(snapshot: WorkspaceSnapshot) -> dict[str, Any]:
    return snapshot.to_dict()


def review_goal(
    workspace: str | Path,
    goal: Mapping[str, Any],
    *,
    reviewer: str = "auto",
    model: str | None = None,
    timeout_seconds: float = 600,
    max_budget_usd: float = 2.0,
    state_root: str | Path | None = None,
    indeterminate_reason_codes: Sequence[str] = (),
    completion_case_evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    root = resolve_workspace(workspace)
    goal_value = _validate_goal(goal, workspace=root)
    if not 30 <= timeout_seconds <= 3600:
        raise DelegationError("invalid_review_timeout", "timeout must be between 30 and 3600 seconds")
    if not 0 < max_budget_usd <= 100:
        raise DelegationError("invalid_review_budget", "review budget must be greater than 0 and at most 100 USD")
    external_reason_codes = tuple(dict.fromkeys(indeterminate_reason_codes))
    if len(external_reason_codes) > 20 or any(
        not _REASON_CODE_RE.fullmatch(code) for code in external_reason_codes
    ):
        raise DelegationError(
            "invalid_review_reason_codes",
            "indeterminate reason codes are invalid",
        )
    monitor = WorkspaceMutationMonitor(root)
    monitor.start()
    try:
        before_capture = workspace_capture(
            root,
            command_timeout_seconds=180,
            allow_filesystem=True,
        )
        before = before_capture.snapshot
        if (
            before.kind not in {"git", "filesystem"}
            or not before.complete
            or before.sha256 is None
        ):
            raise DelegationError(
                "incomplete_workspace_snapshot",
                "review requires a complete bounded Git or filesystem content snapshot",
            )
        gate = _gate_evidence(root, before, state_root)
        prompt = build_review_prompt(
            goal_value,
            repository_evidence=_repository_evidence(before_capture),
            workspace_sha256=before.sha256,
            gate_evidence=gate,
            completion_case_evidence=completion_case_evidence,
        )
        criterion_ids = [str(item["id"]) for item in goal_value["criteria"]]
        adapter_reason_codes = (
            ["filesystem_final_state_only"]
            if before.kind == "filesystem"
            else []
        )
        if reviewer == "consensus":
            if model is not None:
                raise DelegationError(
                    "invalid_consensus_model",
                    "consensus review does not accept one shared model override",
                )
            try:
                consensus_results = [
                    run_reviewer(
                        select_reviewer(
                            name,
                            worker_agent=str(goal_value["worker_agent"]),
                        ),
                        workspace=root,
                        prompt=prompt,
                        criterion_ids=criterion_ids,
                        timeout_seconds=timeout_seconds,
                        model=None,
                        max_budget_usd=max_budget_usd,
                        skip_git_repo_check=before.kind == "filesystem",
                    )
                    for name in ("codex", "claude-code")
                ]
                result = consensus_reviewer_results(
                    consensus_results,
                    criterion_ids=criterion_ids,
                )
            except ReviewerError as exc:
                raise DelegationError(
                    "consensus_reviewer_failed",
                    f"cross-vendor consensus could not complete: {exc.code}",
                ) from exc
        else:
            selected = select_reviewer(
                reviewer,
                worker_agent=str(goal_value["worker_agent"]),
            )
            try:
                result = run_reviewer(
                    selected,
                    workspace=root,
                    prompt=prompt,
                    criterion_ids=criterion_ids,
                    timeout_seconds=timeout_seconds,
                    model=model,
                    max_budget_usd=max_budget_usd,
                    skip_git_repo_check=before.kind == "filesystem",
                )
            except ReviewerError as exc:
                fallback_codes = {
                    "process_timeout",
                    "reviewer_authentication_required",
                    "reviewer_failed",
                }
                if reviewer != "auto" or model is not None or exc.code not in fallback_codes:
                    raise DelegationError(exc.code, str(exc)) from exc
                fallback_name = "codex" if selected == "claude-code" else "claude-code"
                try:
                    fallback = select_reviewer(
                        fallback_name,
                        worker_agent=str(goal_value["worker_agent"]),
                    )
                    result = run_reviewer(
                        fallback,
                        workspace=root,
                        prompt=prompt,
                        criterion_ids=criterion_ids,
                        timeout_seconds=timeout_seconds,
                        model=None,
                        max_budget_usd=max_budget_usd,
                        skip_git_repo_check=before.kind == "filesystem",
                    )
                except ReviewerError as fallback_error:
                    raise DelegationError(
                        "reviewer_fallback_failed",
                        f"auto reviewers failed ({selected}: {exc.code}; "
                        f"{fallback_name}: {fallback_error.code})",
                    ) from fallback_error
                adapter_reason_codes.extend(("preferred_reviewer_unavailable", exc.code))
        after = workspace_snapshot(
            root,
            command_timeout_seconds=180,
            allow_filesystem=True,
        )
    finally:
        monitor.stop()
    mutation = monitor.observation()
    reason_codes = [
        *result.reason_codes,
        *adapter_reason_codes,
        *external_reason_codes,
    ]
    unchanged = (
        after.complete
        and after.sha256 is not None
        and before.sha256 == after.sha256
    )
    verdict = str(result.output["overall_verdict"])
    if external_reason_codes:
        verdict = "indeterminate"
    if not unchanged:
        verdict = "indeterminate"
        reason_codes.append("workspace_changed_during_review")
    if mutation.changed:
        verdict = "indeterminate"
        reason_codes.append("workspace_mutation_observed_during_review")
    if not mutation.available:
        verdict = "indeterminate"
        reason_codes.append("workspace_mutation_monitor_unavailable")
    worker_agent = str(goal_value["worker_agent"])
    reviewer_document: dict[str, Any] = {
        "agent": result.agent,
        "model": result.model,
        "fresh_context": True,
        "read_only": True,
        "cross_vendor": (
            result.agent == "consensus"
            or worker_agent not in {"unknown", result.agent}
        ),
    }
    if result.members:
        reviewer_document["members"] = list(result.members)
    receipt: dict[str, Any] = {
        "schema": REVIEW_SCHEMA,
        "review_id": str(uuid.uuid4()),
        "goal_id": goal_value["goal_id"],
        "created_at": _utc_now(),
        "goal_sha256": goal_value["goal_sha256"],
        "verdict": verdict,
        "model_verdict": result.output["model_overall_verdict"],
        "summary": result.output["summary"],
        "criteria": result.output["criteria"],
        "risks": result.output["risks"],
        "recommended_actions": result.output["recommended_actions"],
        "reason_codes": sorted(set(reason_codes)),
        "reviewer": reviewer_document,
        "confidence": {
            "criteria_source": goal_value["criteria_source"],
            "semantic_verdict_is_ground_truth": False,
            "mechanical_gate_evidence": gate,
            "completion_evidence_case": (
                dict(completion_case_evidence)
                if completion_case_evidence is not None
                else {"available": False}
            ),
        },
        "workspace": {
            "git_head": git_head(root),
            "before": _snapshot_document(before),
            "after": _snapshot_document(after),
            "unchanged_during_review": unchanged,
            "mutation_monitor": mutation.to_dict(),
        },
    }
    receipt["receipt_sha256"] = _document_sha256(
        receipt,
        domain=b"sessionsleuth-delegation-review-v1\0",
    )
    directory = _goal_directory(root, str(goal_value["goal_id"]), state_root)
    reviews = ensure_private_directory(directory / "reviews")
    write_private_json(reviews / f"{receipt['review_id']}.json", receipt)
    write_private_json(directory / "latest-review.json", receipt)
    return receipt


def _load_review_file(path: Path) -> dict[str, Any]:
    try:
        value = read_bounded_json(path, maximum=MAX_REVIEW_STATE_BYTES)
    except ValueError as exc:
        raise DelegationError("invalid_review_state", "latest review state is unsafe") from exc
    if value.get("schema") != REVIEW_SCHEMA:
        raise DelegationError("invalid_review_state", "latest review schema is unsupported")
    digest = value.get("receipt_sha256")
    body = dict(value)
    body.pop("receipt_sha256", None)
    if digest != _document_sha256(
        body,
        domain=b"sessionsleuth-delegation-review-v1\0",
    ):
        raise DelegationError("invalid_review_state", "latest review digest verification failed")
    if (
        value.get("verdict") not in {"pass", "fail", "indeterminate"}
        or not isinstance(value.get("goal_id"), str)
        or not isinstance(value.get("goal_sha256"), str)
        or not isinstance(value.get("created_at"), str)
        or not isinstance(value.get("summary"), str)
        or not isinstance(value.get("recommended_actions"), list)
        or not isinstance(value.get("reason_codes"), list)
        or not isinstance(value.get("reviewer"), Mapping)
    ):
        raise DelegationError("invalid_review_state", "latest review values are invalid")
    return value


def _load_latest_review(directory: Path) -> dict[str, Any] | None:
    path = directory / "latest-review.json"
    if not path.exists() and not path.is_symlink():
        return None
    return _load_review_file(path)


def load_latest_review(
    workspace: str | Path,
    goal_id: str,
    *,
    state_root: str | Path | None = None,
) -> dict[str, Any] | None:
    """Load the integrity-checked latest review bound to one goal."""

    root = resolve_workspace(workspace)
    goal = load_goal(root, goal_id, state_root=state_root)
    review = _load_latest_review(_goal_directory(root, goal_id, state_root))
    if review is not None and (
        review.get("goal_id") != goal["goal_id"]
        or review.get("goal_sha256") != goal["goal_sha256"]
    ):
        raise DelegationError("invalid_review_state", "latest review is bound to another goal")
    return dict(review) if review is not None else None


def discover_goal_reviews(
    workspace: str | Path,
    goal_id: str,
    *,
    state_root: str | Path | None = None,
) -> tuple[dict[str, Any], ...]:
    """Return every integrity-checked review retained for one goal."""

    root = resolve_workspace(workspace)
    goal = load_goal(root, goal_id, state_root=state_root)
    directory = _goal_directory(root, goal_id, state_root) / "reviews"
    try:
        metadata = directory.lstat()
    except FileNotFoundError:
        return ()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise DelegationError("invalid_review_state", "review history directory is unsafe")
    paths: list[Path] = []
    for candidate in directory.iterdir():
        try:
            item = candidate.lstat()
        except OSError as exc:
            raise DelegationError(
                "invalid_review_state",
                "review history changed during discovery",
            ) from exc
        if stat.S_ISLNK(item.st_mode):
            raise DelegationError("invalid_review_state", "review history contains a symlink")
        if stat.S_ISREG(item.st_mode) and candidate.suffix == ".json":
            paths.append(candidate)
        if len(paths) > MAX_REVIEWS_PER_GOAL:
            raise DelegationError("review_limit_exceeded", "review history exceeds its bound")
    reviews = [_load_review_file(path) for path in paths]
    for review in reviews:
        if (
            review.get("goal_id") != goal["goal_id"]
            or review.get("goal_sha256") != goal["goal_sha256"]
        ):
            raise DelegationError("invalid_review_state", "review is bound to another goal")
    reviews.sort(key=lambda item: (str(item.get("created_at")), str(item.get("review_id"))))
    return tuple(dict(review) for review in reviews)


def delegation_inbox(
    workspace: str | Path,
    *,
    state_root: str | Path | None = None,
) -> dict[str, Any]:
    root = resolve_workspace(workspace)
    delegation_root = _delegation_root(root, state_root)
    directories = []
    for candidate in delegation_root.iterdir():
        try:
            metadata = candidate.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode):
            directories.append(candidate)
        if len(directories) > MAX_DELEGATIONS:
            raise DelegationError("delegation_limit_exceeded", "delegation state exceeds its bound")
    items: list[dict[str, Any]] = []
    for directory in directories:
        try:
            goal = read_bounded_json(directory / "goal.json", maximum=MAX_GOAL_STATE_BYTES)
            goal = _validate_goal(goal, workspace=root)
        except ValueError as exc:
            raise DelegationError(
                "invalid_goal_state",
                f"delegation state is invalid for {directory.name}",
            ) from exc
        if goal["goal_id"] != directory.name:
            raise DelegationError("invalid_goal_state", "goal ID does not match its state directory")
        review = _load_latest_review(directory)
        if review is not None and (
            review.get("goal_id") != goal["goal_id"]
            or review.get("goal_sha256") != goal["goal_sha256"]
        ):
            raise DelegationError("invalid_review_state", "latest review is bound to another goal")
        verdict = review.get("verdict") if review else None
        status_value = {
            "pass": "verified",
            "fail": "failed",
            "indeterminate": "needs_review",
        }.get(str(verdict), "pending")
        reviewer_value = review.get("reviewer") if review else None
        items.append(
            {
                "goal_id": goal["goal_id"],
                "title": goal["title"],
                "worker_agent": goal["worker_agent"],
                "created_at": goal["created_at"],
                "status": status_value,
                "verdict": verdict,
                "reviewed_at": review.get("created_at") if review else None,
                "reviewer_agent": (
                    reviewer_value.get("agent") if isinstance(reviewer_value, Mapping) else None
                ),
                "summary": review.get("summary") if review else None,
                "recommended_actions": review.get("recommended_actions", []) if review else [],
                "reason_codes": review.get("reason_codes", []) if review else [],
            }
        )
    items.sort(key=lambda item: str(item["reviewed_at"] or item["created_at"]), reverse=True)
    counts = {status_value: 0 for status_value in ("verified", "failed", "needs_review", "pending")}
    for item in items:
        counts[str(item["status"])] += 1
    return {
        "schema": INBOX_SCHEMA,
        "generated_at": _utc_now(),
        "workspace_locator_sha256": workspace_locator_sha256(root),
        "counts": counts,
        "items": items,
    }


def render_review_text(goal: Mapping[str, Any], receipt: Mapping[str, Any]) -> str:
    reviewer = receipt.get("reviewer")
    reviewer_agent = reviewer.get("agent") if isinstance(reviewer, Mapping) else "unknown"
    workspace = receipt.get("workspace")
    before = workspace.get("before") if isinstance(workspace, Mapping) else None
    workspace_kind = before.get("kind") if isinstance(before, Mapping) else "unknown"
    lines = [
        f"Delegation review: {str(receipt.get('verdict', 'unknown')).upper()}",
        f"Goal: {goal.get('title')}",
        f"Goal ID: {goal.get('goal_id')}",
        f"Worker / reviewer: {goal.get('worker_agent')} / {reviewer_agent}",
        f"Workspace evidence: {workspace_kind}",
        f"Summary: {receipt.get('summary')}",
        "Criteria:",
    ]
    criteria = receipt.get("criteria")
    if isinstance(criteria, list):
        for item in criteria:
            if isinstance(item, Mapping):
                lines.append(
                    f"  [{str(item.get('verdict', 'unknown')).upper()}] "
                    f"{item.get('id')}: {item.get('reason')}"
                )
    actions = receipt.get("recommended_actions")
    if isinstance(actions, list) and actions:
        lines.append("Recommended actions:")
        lines.extend(f"  - {action}" for action in actions)
    reason_codes = receipt.get("reason_codes")
    if isinstance(reason_codes, list) and reason_codes:
        lines.append(f"Reason codes: {', '.join(str(item) for item in reason_codes)}")
    lines.append(f"Receipt SHA-256: {receipt.get('receipt_sha256')}")
    return "\n".join(lines) + "\n"


def render_inbox_text(inbox: Mapping[str, Any]) -> str:
    counts = inbox.get("counts")
    values = counts if isinstance(counts, Mapping) else {}
    lines = [
        "Delegation inbox",
        (
            "Verified: {verified} | Failed: {failed} | Needs review: {needs_review} | "
            "Pending: {pending}"
        ).format(
            verified=values.get("verified", 0),
            failed=values.get("failed", 0),
            needs_review=values.get("needs_review", 0),
            pending=values.get("pending", 0),
        ),
    ]
    items = inbox.get("items")
    if not isinstance(items, list) or not items:
        lines.append("No delegation goals recorded for this workspace.")
        return "\n".join(lines) + "\n"
    for item in items:
        if not isinstance(item, Mapping):
            continue
        lines.append(
            f"[{str(item.get('status', 'pending')).upper()}] "
            f"{item.get('goal_id')}  {item.get('title')}"
        )
        if item.get("summary"):
            lines.append(f"  {item.get('summary')}")
    return "\n".join(lines) + "\n"
