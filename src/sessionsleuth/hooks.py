"""Claude Code and Codex hook adapters for evidence-gated completion."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from .ci_evidence import (
    CIEvidenceError,
    TrustedCIValidation,
    load_trusted_ci_validations,
)
from .ci_trust import CITrustError, load_ci_trust
from .gate_policy import (
    GatePolicy,
    PolicyError,
    load_policy,
    matched_checks,
    requirements_for_paths,
)
from .gate_state import (
    EvidenceLedger,
    StateError,
    WorkspaceSnapshot,
    git_head,
    resolve_workspace,
    workspace_snapshot,
)

MAX_HOOK_INPUT_BYTES = 2 * 1024 * 1024
HOOK_INTEGRATION_ID = "sessionsleuth-v1"
_MUTATION_TOOLS = frozenset(
    {
        "apply_patch",
        "edit",
        "multiedit",
        "notebookedit",
        "write",
        "write_file",
        "create_file",
        "filechanged",
    }
)
_SHELL_TOOLS = frozenset({"bash", "shell", "exec_command", "powershell"})
_SHELL_MUTATION_RE = re.compile(
    r"(?i)(?:\bsed\s+-i\b|\b(?:cp|mv|touch|mkdir|install|truncate)\b|"
    r"\b(?:npm|pnpm|yarn|pip|uv|cargo)\s+(?:add|install|remove)\b|"
    r"\bgit\s+(?:commit|merge|rebase|cherry-pick|checkout|switch|restore)\b|"
    r"(?:^|[;&|])\s*[^\n]+\s*(?:>|>>)\s*[^&|])"
)
_VALIDATION_RE = re.compile(
    r"(?i)(?:^|[;&|]\s*)(?:python(?:3(?:\.\d+)?)?\s+-m\s+)?(?:pytest|unittest)\b|"
    r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|check|lint|build)\b|"
    r"\b(?:go\s+test|cargo\s+(?:test|check|clippy)|mvn\s+test|gradle\s+test|"
    r"ruff\s+(?:check|format)|mypy\b|pyright\b|tsc\b|eslint\b|"
    r"make\s+(?:test|check|lint))"
)
_PATCH_PATH_RE = re.compile(
    r"(?m)^\*\*\* (?:Add File|Update File|Delete File|Move to):\s+([^\r\n]+)$"
)
_REMOTE_PIPE_RE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\n|]*(?:\||\|&)\s*(?:sudo\s+)?(?:ba|z|fi)?sh\b"
)
_DESTRUCTIVE_RE = re.compile(
    r"(?i)(?:\brm\s+[^\n;&|]*-[^\n;&|]*r[^\n;&|]*f|"
    r"\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[^\s]*f|"
    r"\bgit\s+push\b[^\n]*(?:--force|-f\b)|\b(?:mkfs|wipefs)\b|"
    r"\bdd\s+[^\n]*\bof=/dev/)"
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:\.env(?:\.[^/\\\s]+)?|\.ssh|\.aws|\.kube|\.gnupg|"
    r"auth\.json|credentials(?:\.json)?|\.npmrc|\.pypirc|id_(?:rsa|ed25519))"
)
_FAILURE_STATUS = frozenset({"error", "failed", "failure", "cancelled", "canceled"})
_SUCCESS_STATUS = frozenset({"ok", "success", "succeeded", "completed", "complete"})


class HookError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _sha256(value: str, domain: bytes) -> str:
    return hashlib.sha256(domain + value.encode("utf-8", errors="replace")).hexdigest()


def _command(payload: Mapping[str, Any]) -> str:
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, Mapping):
        return ""
    for name in ("command", "cmd", "script"):
        value = tool_input.get(name)
        if isinstance(value, str):
            return value
        if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
            strings = [item for item in value if isinstance(item, str)]
            if len(strings) == len(value):
                return " ".join(strings)
    return ""


def _status_values(value: Any) -> tuple[bool, ...]:
    results: list[bool] = []
    stack = [value]
    visited = 0
    while stack and visited < 256:
        item = stack.pop()
        visited += 1
        if isinstance(item, Mapping):
            for key, nested in item.items():
                folded = str(key).casefold()
                if folded in {"exit_code", "exitcode", "returncode"} and isinstance(nested, int):
                    results.append(nested == 0)
                elif folded in {"success", "ok"} and isinstance(nested, bool):
                    results.append(nested)
                elif folded in {"is_error", "iserror"} and isinstance(nested, bool):
                    results.append(not nested)
                elif folded == "status" and isinstance(nested, str):
                    status = nested.casefold()
                    if status in _SUCCESS_STATUS:
                        results.append(True)
                    elif status in _FAILURE_STATUS:
                        results.append(False)
                elif isinstance(nested, Mapping | list | tuple):
                    stack.append(nested)
        elif isinstance(item, Sequence) and not isinstance(item, str | bytes | bytearray):
            stack.extend(item)
    return tuple(results)


def _tool_succeeded(payload: Mapping[str, Any], *, agent: str) -> bool | None:
    event_name = str(payload.get("hook_event_name", ""))
    if event_name == "PostToolUseFailure":
        return False
    if event_name != "PostToolUse":
        return None
    if agent == "claude-code":
        return True
    statuses = _status_values(payload.get("tool_response"))
    if False in statuses:
        return False
    if True in statuses:
        return True
    tool_name = str(payload.get("tool_name", "")).casefold()
    return True if tool_name not in _SHELL_TOOLS else None


def _collect_paths(value: Any) -> tuple[str, ...]:
    paths: list[str] = []
    stack: list[tuple[str | None, Any]] = [(None, value)]
    visited = 0
    while stack and visited < 512 and len(paths) < 64:
        key, item = stack.pop()
        visited += 1
        if isinstance(item, Mapping):
            stack.extend((str(nested_key), nested) for nested_key, nested in item.items())
        elif isinstance(item, Sequence) and not isinstance(item, str | bytes | bytearray):
            stack.extend((key, nested) for nested in item)
        elif isinstance(item, str) and key is not None:
            folded = key.casefold()
            if folded in {
                "path",
                "file_path",
                "filepath",
                "notebook_path",
                "old_path",
                "new_path",
            }:
                paths.append(item)
    return tuple(paths)


def _relative_paths(
    payload: Mapping[str, Any],
    *,
    workspace: Path,
    command: str,
) -> tuple[tuple[str, ...], bool]:
    raw = list(_collect_paths(payload.get("tool_input")))
    if str(payload.get("tool_name", "")).casefold() == "apply_patch":
        raw.extend(match.group(1).strip() for match in _PATCH_PATH_RE.finditer(command))
    result: list[str] = []
    unknown = False
    for value in raw:
        if not value or "\x00" in value or len(value) > 4096:
            unknown = True
            continue
        try:
            candidate = Path(value).expanduser()
            resolved = (
                candidate.resolve(strict=False)
                if candidate.is_absolute()
                else (workspace / candidate).resolve(strict=False)
            )
            relative = resolved.relative_to(workspace).as_posix()
        except (OSError, RuntimeError, ValueError):
            unknown = True
            continue
        if relative in {"", "."} or PurePosixPath(relative).is_absolute():
            unknown = True
            continue
        result.append(relative)
    return tuple(dict.fromkeys(result)), unknown


def _risk_codes(command: str, tool_input: Any, *, external_path: bool) -> tuple[str, ...]:
    risks: list[str] = []
    if _REMOTE_PIPE_RE.search(command):
        risks.append("remote-pipe-shell")
    if _DESTRUCTIVE_RE.search(command):
        risks.append("destructive-command")
    try:
        serialized = json.dumps(tool_input, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        serialized = ""
    if _SENSITIVE_PATH_RE.search(serialized):
        risks.append("sensitive-path")
    if external_path:
        risks.append("workspace-boundary")
    return tuple(dict.fromkeys(risks))


def _is_mutation(tool_name: str, command: str) -> bool:
    folded = tool_name.casefold()
    return folded in _MUTATION_TOOLS or (
        folded in _SHELL_TOOLS and bool(_SHELL_MUTATION_RE.search(command))
    )


def _is_validation(command: str) -> bool:
    return bool(command and _VALIDATION_RE.search(command))


def _snapshot_from_data(data: Mapping[str, Any]) -> WorkspaceSnapshot | None:
    value = data.get("workspace_state")
    if not isinstance(value, Mapping):
        return None
    kind = value.get("kind")
    digest = value.get("sha256")
    complete = value.get("complete")
    changed = value.get("changed_entries")
    if not isinstance(kind, str) or not isinstance(complete, bool):
        return None
    if digest is not None and not isinstance(digest, str):
        return None
    if changed is not None and not isinstance(changed, int):
        return None
    return WorkspaceSnapshot(kind, digest, complete, changed)


def _record_session_start(
    payload: Mapping[str, Any],
    *,
    ledger: EvidenceLedger,
    policy: GatePolicy,
    snapshot: WorkspaceSnapshot,
) -> None:
    source = payload.get("source")
    ledger.append(
        "session_start",
        {
            "source": source if isinstance(source, str) and len(source) <= 64 else "unknown",
            "policy_sha256": policy.sha256,
            "workspace_state": snapshot.to_dict(),
        },
    )


def _record_tool_event(
    payload: Mapping[str, Any],
    *,
    ledger: EvidenceLedger,
    policy: GatePolicy,
    agent: str,
) -> None:
    tool_name = str(payload.get("tool_name", "unknown"))[:128]
    command = _command(payload)
    mutation = _is_mutation(tool_name, command)
    validation = _is_validation(command)
    paths, external_path = _relative_paths(payload, workspace=ledger.workspace, command=command)
    risks = _risk_codes(command, payload.get("tool_input"), external_path=external_path)
    snapshot = workspace_snapshot(ledger.workspace)
    required: tuple[str, ...] = ()
    exempt = False
    generic_required = False
    if mutation:
        path_unknown = external_path or (not paths and tool_name.casefold() in _SHELL_TOOLS)
        required, exempt = requirements_for_paths(
            policy,
            paths,
            unknown_paths=path_unknown,
        )
        generic_required = not exempt and not required
    checks = matched_checks(policy, command) if validation else ()
    recognized_validation = validation
    success = _tool_succeeded(payload, agent=agent)
    tool_use_id = payload.get("tool_use_id")
    path_digest = _sha256(
        "\0".join(sorted(paths)), b"sessionsleuth-path-set-v1\0"
    ) if paths else None
    ledger.append(
        "tool_evidence",
        {
            "tool_name": tool_name,
            "tool_use_sha256": _sha256(
                str(tool_use_id), b"sessionsleuth-tool-use-v1\0"
            ) if tool_use_id is not None else None,
            "command_sha256": _sha256(
                command, b"sessionsleuth-command-v1\0"
            ) if command else None,
            "mutation": mutation,
            "path_count": len(paths),
            "path_set_sha256": path_digest,
            "validation_exempt": exempt,
            "required_check_ids": list(required),
            "requires_generic_validation": generic_required,
            "validation": validation,
            "recognized_validation": recognized_validation,
            "matched_check_ids": list(checks),
            "success": success,
            "risk_codes": list(risks),
            "policy_sha256": policy.sha256,
            "workspace_state": snapshot.to_dict(),
        },
    )


def evaluate_gate_events(
    events: Sequence[Mapping[str, Any]],
    *,
    policy: GatePolicy,
    current: WorkspaceSnapshot,
    ci_validations: Sequence[TrustedCIValidation] = (),
) -> tuple[tuple[str, ...], tuple[str, ...], dict[str, Any], str | None]:
    pending: set[str] = set()
    generic_pending = False
    policy_validation_needed = False
    mutation_count = 0
    validation_count = 0
    successful_validation_count = 0
    last_mutation_sequence: int | None = None
    last_observed_snapshot: WorkspaceSnapshot | None = None
    failed_after_mutation = False
    risks: set[str] = set()
    evidence_ids: list[str] = []
    for event in events:
        data = event.get("data")
        if not isinstance(data, Mapping):
            continue
        observed = _snapshot_from_data(data)
        if event.get("event_type") != "tool_evidence":
            if observed is not None:
                last_observed_snapshot = observed
            continue
        inferred_mutation = (
            data.get("mutation") is not True
            and observed is not None
            and last_observed_snapshot is not None
            and observed.complete
            and last_observed_snapshot.complete
            and observed.sha256 != last_observed_snapshot.sha256
        )
        if observed is not None:
            last_observed_snapshot = observed
        risk_values = data.get("risk_codes")
        if isinstance(risk_values, list):
            risks.update(item for item in risk_values if isinstance(item, str))
        if data.get("mutation") is True or inferred_mutation:
            mutation_count += 1
            last_mutation_sequence = event.get("sequence") if isinstance(event.get("sequence"), int) else None
            if inferred_mutation:
                current_checks = set(policy.check_commands())
                if current_checks:
                    pending.update(current_checks)
                else:
                    generic_pending = True
            elif data.get("policy_sha256") != policy.sha256:
                policy_validation_needed = True
                current_checks = set(policy.check_commands())
                if current_checks:
                    pending.update(current_checks)
                else:
                    generic_pending = True
            elif data.get("validation_exempt") is not True:
                required = data.get("required_check_ids")
                if isinstance(required, list):
                    pending.update(item for item in required if isinstance(item, str))
                if data.get("requires_generic_validation") is True:
                    generic_pending = True
        if data.get("validation") is True:
            validation_count += 1
            success = data.get("success")
            if success is True:
                successful_validation_count += 1
                matched = data.get("matched_check_ids")
                if isinstance(matched, list):
                    matched_set = {item for item in matched if isinstance(item, str)}
                    pending.difference_update(matched_set)
                    if matched_set:
                        evidence_ids.append(str(event.get("entry_sha256", "")))
                if data.get("recognized_validation") is True:
                    generic_pending = False
                    evidence_ids.append(str(event.get("entry_sha256", "")))
                if data.get("policy_sha256") == policy.sha256 and not pending and not generic_pending:
                    policy_validation_needed = False
                failed_after_mutation = False
            elif success is False and (pending or generic_pending):
                failed_after_mutation = True
    for validation in ci_validations:
        matched = pending.intersection(validation.check_ids)
        if not matched:
            continue
        pending.difference_update(matched)
        validation_count += 1
        successful_validation_count += 1
        evidence_ids.append(validation.receipt_sha256)
        failed_after_mutation = False
        if not pending and not generic_pending:
            policy_validation_needed = False
    reasons: list[str] = []
    if pending:
        reasons.append("missing_required_checks")
    if generic_pending:
        reasons.append("missing_generic_validation")
    if failed_after_mutation:
        reasons.append("latest_validation_failed")
    if policy_validation_needed:
        reasons.append("policy_changed_during_session")
    if (
        last_observed_snapshot is not None
        and current.complete
        and last_observed_snapshot.complete
        and current.sha256 != last_observed_snapshot.sha256
    ):
        reasons.append("workspace_changed_outside_observed_tools")
        generic_pending = True
    head = None
    if events:
        value = events[-1].get("entry_sha256")
        head = value if isinstance(value, str) else None
    evidence = {
        "mutation_count": mutation_count,
        "validation_count": validation_count,
        "successful_validation_count": successful_validation_count,
        "last_mutation_sequence": last_mutation_sequence,
        "validation_evidence_sha256": list(dict.fromkeys(item for item in evidence_ids if item)),
        "security_observation_codes": sorted(risks),
        "state_binding": "git-and-ledger" if current.complete else "ledger-only",
    }
    return tuple(dict.fromkeys(reasons)), tuple(sorted(pending)), evidence, head


def gate_cycle_digest(
    *,
    policy: GatePolicy,
    reasons: tuple[str, ...],
    missing: tuple[str, ...],
    evidence: Mapping[str, Any],
    snapshot: WorkspaceSnapshot,
) -> str:
    value = {
        "policy_sha256": policy.sha256,
        "reason_codes": list(reasons),
        "missing_check_ids": list(missing),
        "last_mutation_sequence": evidence.get("last_mutation_sequence"),
        "workspace_state_sha256": snapshot.sha256,
    }
    encoded = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(b"sessionsleuth-gate-cycle-v1\0" + encoded).hexdigest()


def _block_reason(
    reasons: tuple[str, ...],
    missing: tuple[str, ...],
    policy: GatePolicy,
) -> str:
    lines = [
        "SessionSleuth evidence gate blocked completion.",
        "Fresh, mechanically verifiable evidence is missing after the latest relevant workspace change.",
    ]
    commands = policy.check_commands()
    if missing:
        lines.append("Run these required checks and fix any failure:")
        lines.extend(f"- {check_id}: {commands.get(check_id, 'configured check')}" for check_id in missing)
    elif "missing_generic_validation" in reasons:
        lines.append("Run the repository's relevant deterministic test, lint, or build command and fix any failure.")
    if "workspace_changed_outside_observed_tools" in reasons:
        lines.append("The Git state changed without a matching observed mutation; inspect the diff before validating again.")
    if "policy_changed_during_session" in reasons:
        lines.append("The gate policy changed during this session; validate against the current policy.")
    lines.append("Do not report completion until the checks pass after the final change.")
    return "\n".join(lines)[:8000]


def _warning_message(code: str, message: str) -> dict[str, Any]:
    return {
        "systemMessage": (
            f"SessionSleuth could not issue a trusted completion receipt ({code}). "
            f"{message} Review `sessionsleuth status` before relying on completion."
        )[:2000]
    }


def handle_hook(
    payload: Mapping[str, Any],
    *,
    agent: str,
    state_root: str | Path | None = None,
) -> dict[str, Any] | None:
    """Handle one native hook payload without persisting raw input or output."""

    if agent not in {"claude-code", "codex"}:
        raise HookError("unsupported_agent", "hook agent must be claude-code or codex")
    session_id = payload.get("session_id")
    cwd = payload.get("cwd")
    event_name = payload.get("hook_event_name")
    if not isinstance(session_id, str) or not session_id or len(session_id) > 512:
        raise HookError("invalid_hook_input", "hook session_id is missing or invalid")
    if not isinstance(cwd, str) or not cwd or len(cwd) > 8192:
        raise HookError("invalid_hook_input", "hook cwd is missing or invalid")
    if event_name not in {"SessionStart", "PostToolUse", "PostToolUseFailure", "Stop"}:
        return None
    try:
        workspace = resolve_workspace(cwd)
        policy = load_policy(workspace)
        ledger = EvidenceLedger(
            workspace=workspace,
            session_id=session_id,
            agent=agent,
            root=state_root,
        )
        if event_name == "SessionStart":
            snapshot = workspace_snapshot(workspace)
            _record_session_start(
                payload,
                ledger=ledger,
                policy=policy,
                snapshot=snapshot,
            )
            return None
        if event_name in {"PostToolUse", "PostToolUseFailure"}:
            _record_tool_event(
                payload,
                ledger=ledger,
                policy=policy,
                agent=agent,
            )
            return None
        background = payload.get("background_tasks")
        if isinstance(background, list) and background:
            return None
        snapshot = workspace_snapshot(workspace)
        events = ledger.read_events()
        trust = load_ci_trust(workspace)
        ci_validations = (
            load_trusted_ci_validations(
                workspace,
                policy=policy,
                trust=trust,
                commit_sha=git_head(workspace),
                state_root=state_root,
            )
            if snapshot.complete and snapshot.changed_entries == 0
            else ()
        )
        reasons, missing, evidence, head = evaluate_gate_events(
            events,
            policy=policy,
            current=snapshot,
            ci_validations=ci_validations,
        )
        candidate_block = bool(reasons)
        cycle = gate_cycle_digest(
            policy=policy,
            reasons=reasons,
            missing=missing,
            evidence=evidence,
            snapshot=snapshot,
        )
        verdict, retries, _receipt = ledger.record_decision(
            candidate_block=candidate_block,
            cycle_sha256=cycle,
            max_retries=policy.max_retries,
            policy_sha256=policy.sha256,
            reasons=reasons,
            missing_checks=missing,
            snapshot=snapshot,
            evidence=evidence,
            advisory=policy.mode == "advisory",
            expected_head=head,
        )
        reason = _block_reason(reasons, missing, policy)
        if verdict == "block":
            return {"decision": "block", "reason": reason}
        if verdict == "advisory" and reasons:
            return {"systemMessage": f"SessionSleuth advisory: {reason}"[:8000]}
        if verdict == "needs_review":
            return {
                "systemMessage": (
                    f"SessionSleuth stopped automatic continuation after {retries} attempts. "
                    "The completion receipt is NEEDS_REVIEW. Run `sessionsleuth status` and review the workspace manually."
                )
            }
        return None
    except (CIEvidenceError, CITrustError, PolicyError, StateError) as exc:
        return _warning_message(exc.code, str(exc))
