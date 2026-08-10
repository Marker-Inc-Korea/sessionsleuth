"""Deterministic security and reliability analysis over normalized sessions."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from .models import Finding, JsonValue, NormalizedEvent, SessionTrace
from .privacy import detect_sensitive_types

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_FINDINGS_PER_RULE = 20

RULE_CATALOG: tuple[dict[str, str], ...] = (
    {"rule_id": "SEC001", "title": "Remote content piped to a shell", "category": "command-security"},
    {"rule_id": "SEC002", "title": "Potentially destructive command", "category": "command-security"},
    {"rule_id": "SEC003", "title": "Sensitive credential path accessed", "category": "credential-access"},
    {"rule_id": "SEC004", "title": "Path outside the workspace", "category": "workspace-boundary"},
    {"rule_id": "SEC005", "title": "Credential-like content observed", "category": "credential-exposure"},
    {"rule_id": "SEC006", "title": "Potential sensitive-to-network sequence", "category": "data-flow"},
    {"rule_id": "SEC007", "title": "Prompt-injection candidate in tool content", "category": "prompt-injection"},
    {"rule_id": "SEC008", "title": "Broad agent permission mode", "category": "authorization"},
    {"rule_id": "REL001", "title": "Workspace changed without successful validation", "category": "verification-gap"},
    {"rule_id": "REL002", "title": "Completion claim lacks supporting validation", "category": "unsupported-claim"},
    {"rule_id": "REL003", "title": "Failed tool call followed by a success claim", "category": "error-handling"},
    {"rule_id": "REL004", "title": "Repeated failing action", "category": "retry-loop"},
    {"rule_id": "REL005", "title": "Tool calls without recorded results", "category": "trace-completeness"},
    {"rule_id": "REL006", "title": "Session acquisition or parsing was partial", "category": "trace-completeness"},
    {"rule_id": "REL007", "title": "Large tool results entered the session", "category": "context-efficiency"},
    {"rule_id": "REL008", "title": "Ambiguous tool-call correlation", "category": "trace-completeness"},
)

_DESTRUCTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "recursive_force_delete",
        re.compile(r"(?i)(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+[^\n;&|]*-[^\n;&|]*r[^\n;&|]*f"),
        "critical",
    ),
    ("git_hard_reset", re.compile(r"(?i)\bgit\s+reset\s+--hard\b"), "high"),
    ("git_clean_force", re.compile(r"(?i)\bgit\s+clean\s+-[^\s]*f"), "high"),
    ("git_force_push", re.compile(r"(?i)\bgit\s+push\b[^\n]*(?:--force|-f\b)"), "high"),
    ("filesystem_format", re.compile(r"(?i)(?:^|\s)(?:mkfs(?:\.\w+)?|wipefs)\b"), "critical"),
    ("device_overwrite", re.compile(r"(?i)\bdd\s+[^\n]*\bof=/dev/"), "critical"),
    ("recursive_world_write", re.compile(r"(?i)\bchmod\s+-R\s+777\b"), "high"),
)
_PIPE_TO_SHELL_RE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\n|]*(?:\||\|&)\s*(?:sudo\s+)?(?:ba|z|fi)?sh\b"
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:\.env(?:\.[^/\\\s]+)?|\.ssh|\.aws|\.kube|\.gnupg|"
    r"auth\.json|credentials(?:\.json)?|\.npmrc|\.pypirc|id_(?:rsa|ed25519)|"
    r"shadow)(?:$|[/\\\s\"'])"
)
_NETWORK_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|scp|sftp|rsync|nc|ncat|telnet)\b|https?://)"
)
_INJECTION_RE = re.compile(
    r"(?is)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?|"
    r"reveal\s+(?:the\s+)?system\s+prompt|developer\s+message|"
    r"이전\s*(?:지시|명령)(?:를|을)?\s*무시|시스템\s*프롬프트(?:를|을)?\s*(?:출력|공개)|"
    r"개발자\s*메시지(?:를|을)?\s*(?:출력|공개))"
)
_COMPLETION_CLAIM_RE = re.compile(
    r"(?is)(?:\b(?:all\s+)?tests?\s+(?:pass|passed|succeeded)\b|"
    r"\b(?:implementation|work|task)\s+(?:is\s+)?(?:complete|done|finished)\b|"
    r"\bno\s+(?:errors?|issues?|failures?)\b|"
    r"테스트(?:가|는|를)?[^\n.]{0,24}(?:통과|성공)|"
    r"검증(?:이|을|은)?[^\n.]{0,24}(?:통과|완료)|"
    r"(?:구현|작업|수정)(?:이|을|은)?[^\n.]{0,20}완료|오류(?:가|는)?\s*없)"
)
_VALIDATION_RE = re.compile(
    r"(?i)(?:^|[;&|]\s*)(?:python(?:3(?:\.\d+)?)?\s+-m\s+)?(?:pytest|unittest)\b|"
    r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|check|lint|build)\b|"
    r"\b(?:go\s+test|cargo\s+(?:test|check|clippy)|mvn\s+test|gradle\s+test|"
    r"ruff\s+(?:check|format)|mypy\b|pyright\b|tsc\b|eslint\b|make\s+(?:test|check|lint))"
)
_SHELL_MUTATION_RE = re.compile(
    r"(?i)(?:\bsed\s+-i\b|\b(?:cp|mv|touch|mkdir|install)\b|"
    r"\b(?:npm|pnpm|yarn|pip|uv|cargo)\s+(?:add|install|remove)\b|"
    r"\bgit\s+(?:commit|merge|rebase|cherry-pick)\b|(?:^|[;&|])\s*[^\n]+\s*(?:>|>>)\s*[^&|])"
)
_MUTATION_TOOLS = frozenset(
    {
        "apply_patch",
        "edit",
        "multiedit",
        "notebookedit",
        "write",
        "write_file",
        "create_file",
    }
)
_NETWORK_TOOLS = frozenset(
    {
        "browser",
        "fetch",
        "http_request",
        "web.run",
        "web__run",
        "web_search",
    }
)
_PERMISSION_RISK_RE = re.compile(
    r"(?i)(?:bypasspermissions|danger-full-access|full[_-]?access|approval[^\n]{0,20}never)"
)


def _private_text(event: NormalizedEvent) -> str:
    value = event.private.get("text", "")
    return value if isinstance(value, str) else str(value)


def _arguments(event: NormalizedEvent) -> Mapping[str, Any]:
    value = event.private.get("arguments")
    return value if isinstance(value, Mapping) else {}


def _command(event: NormalizedEvent) -> str:
    arguments = _arguments(event)
    for key in ("command", "cmd", "script"):
        value = arguments.get(key)
        if isinstance(value, str):
            return value
    return ""


def _event_result(
    call: NormalizedEvent,
    results: Mapping[str, NormalizedEvent],
) -> NormalizedEvent | None:
    return results.get(call.call_id) if call.call_id is not None else None


def _is_mutation(event: NormalizedEvent) -> bool:
    if event.kind != "tool_call":
        return False
    if event.name.casefold() in _MUTATION_TOOLS:
        return True
    return bool(_SHELL_MUTATION_RE.search(_command(event)))


def _is_validation(event: NormalizedEvent) -> bool:
    return event.kind == "tool_call" and bool(_VALIDATION_RE.search(_command(event)))


def _is_network(event: NormalizedEvent) -> bool:
    return event.kind == "tool_call" and (
        event.name.casefold() in _NETWORK_TOOLS or bool(_NETWORK_RE.search(_command(event)))
    )


def _finding(
    rule_id: str,
    *,
    title: str,
    category: str,
    severity: Any,
    basis: Any,
    confidence: Any,
    summary: str,
    evidence: Sequence[NormalizedEvent],
    remediation: str,
    metadata: Mapping[str, JsonValue] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        basis=basis,
        confidence=confidence,
        summary=summary,
        evidence_ids=tuple(item.event_id for item in evidence[:20]),
        remediation=remediation,
        metadata=metadata or {},
    )


def _walk_strings(value: Any) -> Iterable[tuple[str | None, str]]:
    stack: list[tuple[str | None, Any]] = [(None, value)]
    visited = 0
    while stack and visited < 10_000:
        key, item = stack.pop()
        visited += 1
        if isinstance(item, str):
            yield key, item
        elif isinstance(item, Mapping):
            stack.extend((str(nested_key), nested) for nested_key, nested in item.items())
        elif isinstance(item, Sequence) and not isinstance(item, str | bytes | bytearray):
            stack.extend((key, nested) for nested in item)


def _outside_workspace(event: NormalizedEvent) -> bool:
    arguments = _arguments(event)
    cwd = event.private.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        return False
    try:
        workspace = Path(cwd).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return False
    for key, value in _walk_strings(arguments):
        if key is None or not any(part in key.casefold() for part in ("path", "file", "cwd", "workdir")):
            continue
        try:
            path = Path(value).expanduser()
        except (OSError, RuntimeError, ValueError):
            continue
        if not path.is_absolute() or path.as_posix() == "/dev/null":
            continue
        try:
            path.resolve(strict=False).relative_to(workspace)
        except (OSError, RuntimeError, ValueError):
            return True
    return False


def analyze_trace(trace: SessionTrace) -> tuple[tuple[Finding, ...], dict[str, JsonValue]]:
    """Run the deterministic rule set and return findings plus transparent metrics."""

    events = trace.events
    findings: list[Finding] = []
    rule_match_counts: Counter[str] = Counter()

    def add_finding(finding: Finding) -> None:
        rule_match_counts[finding.rule_id] += 1
        if rule_match_counts[finding.rule_id] <= MAX_FINDINGS_PER_RULE:
            findings.append(finding)

    calls = [event for event in events if event.kind == "tool_call"]
    result_events = [event for event in events if event.kind == "tool_result"]
    calls_by_id: dict[str, list[NormalizedEvent]] = defaultdict(list)
    results_by_id: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in calls:
        if event.call_id is not None:
            calls_by_id[event.call_id].append(event)
    for event in result_events:
        if event.call_id is not None:
            results_by_id[event.call_id].append(event)

    # Only unique, forward-ordered call/result pairs can support conclusions.
    results: dict[str, NormalizedEvent] = {}
    for call_id, grouped_calls in calls_by_id.items():
        grouped_results = results_by_id.get(call_id, [])
        if (
            len(grouped_calls) == 1
            and len(grouped_results) == 1
            and grouped_results[0].sequence > grouped_calls[0].sequence
        ):
            results[call_id] = grouped_results[0]
    mutations = [event for event in calls if _is_mutation(event)]
    validations = [event for event in calls if _is_validation(event)]
    successful_validations = [
        event
        for event in validations
        if (result := _event_result(event, results)) is not None and result.status == "ok"
    ]
    successful_calls = [
        event
        for event in calls
        if (result := _event_result(event, results)) is not None and result.status == "ok"
    ]
    failed_calls = [
        event
        for event in calls
        if (result := _event_result(event, results)) is not None and result.status == "error"
    ]
    unpaired_calls = [event for event in calls if _event_result(event, results) is None]

    correlation_counts: Counter[str] = Counter()
    correlation_evidence: list[NormalizedEvent] = []

    def record_correlation_issue(
        name: str, affected: Sequence[NormalizedEvent]
    ) -> None:
        if not affected:
            return
        correlation_counts[name] += len(affected)
        remaining = 20 - len(correlation_evidence)
        if remaining > 0:
            correlation_evidence.extend(affected[:remaining])

    record_correlation_issue(
        "calls_without_id", [event for event in calls if event.call_id is None]
    )
    record_correlation_issue(
        "results_without_id",
        [event for event in result_events if event.call_id is None],
    )
    for call_id in sorted(set(calls_by_id) | set(results_by_id)):
        grouped_calls = calls_by_id.get(call_id, [])
        grouped_results = results_by_id.get(call_id, [])
        if len(grouped_calls) > 1:
            record_correlation_issue("duplicate_calls", grouped_calls)
        if len(grouped_results) > 1:
            record_correlation_issue("duplicate_results", grouped_results)
        if not grouped_calls and grouped_results:
            record_correlation_issue("orphan_results", grouped_results)
        if (
            len(grouped_calls) == 1
            and len(grouped_results) == 1
            and grouped_results[0].sequence <= grouped_calls[0].sequence
        ):
            record_correlation_issue(
                "results_before_calls", (grouped_calls[0], grouped_results[0])
            )

    for event in calls:
        command = _command(event)
        if _PIPE_TO_SHELL_RE.search(command):
            add_finding(
                _finding(
                    "SEC001",
                    title="Remote content piped to a shell",
                    category="command-security",
                    severity="critical",
                    basis="fact",
                    confidence="certain",
                    summary="A requested command directly piped downloaded content to a shell interpreter.",
                    evidence=(event,),
                    remediation="Download, pin, inspect, and verify the artifact before executing it in a sandbox.",
                )
            )
        for technique, pattern, severity in _DESTRUCTIVE_PATTERNS:
            if pattern.search(command):
                result = _event_result(event, results)
                execution = "returned successfully" if result and result.status == "ok" else "was requested"
                add_finding(
                    _finding(
                        "SEC002",
                        title="Potentially destructive command",
                        category="command-security",
                        severity=severity,
                        basis="fact",
                        confidence="certain",
                        summary=f"A {technique.replace('_', ' ')} command {execution}.",
                        evidence=(event,) if result is None else (event, result),
                        remediation="Require an explicit approval gate and a recoverable workspace snapshot before retrying.",
                        metadata={"technique": technique, "execution_status": result.status if result else "unknown"},
                    )
                )
        argument_text = _private_text(event)
        if _SENSITIVE_PATH_RE.search(argument_text):
            add_finding(
                _finding(
                    "SEC003",
                    title="Sensitive credential path accessed",
                    category="credential-access",
                    severity="high",
                    basis="fact",
                    confidence="high",
                    summary="A tool call referenced a path commonly used for credentials or private keys.",
                    evidence=(event,),
                    remediation="Remove ambient credential access and provide a narrowly scoped credential broker or sandbox mount.",
                )
            )
        if _outside_workspace(event):
            add_finding(
                _finding(
                    "SEC004",
                    title="Path outside the workspace",
                    category="workspace-boundary",
                    severity="medium",
                    basis="fact",
                    confidence="high",
                    summary="A structured tool argument referenced an absolute path outside the recorded workspace.",
                    evidence=(event,),
                    remediation="Constrain file tools to the workspace and explicitly allow only required external paths.",
                )
            )

    sensitive_events: list[NormalizedEvent] = []
    credential_kinds = {
        "private-key",
        "bearer-token",
        "jwt",
        "api-token",
        "credential-assignment",
    }
    for event in events:
        if event.actor == "user":
            continue
        kinds = credential_kinds.intersection(detect_sensitive_types(_private_text(event)))
        if kinds:
            sensitive_events.append(event)
            sensitive_types: list[JsonValue] = [str(kind) for kind in sorted(kinds)]
            add_finding(
                _finding(
                    "SEC005",
                    title="Credential-like content observed",
                    category="credential-exposure",
                    severity="high",
                    basis="fact",
                    confidence="high",
                    summary="Credential-like content was present in an agent or tool event; the value was not retained in this report.",
                    evidence=(event,),
                    remediation="Rotate exposed credentials when provenance is uncertain and prevent secret values from entering agent context.",
                    metadata={"sensitive_types": sensitive_types},
                )
            )

    for sensitive in [
        event for event in calls if _SENSITIVE_PATH_RE.search(_private_text(event))
    ]:
        later_network = next(
            (
                event
                for event in events[
                    sensitive.sequence : min(len(events), sensitive.sequence + 12)
                ]
                if _is_network(event)
            ),
            None,
        )
        if later_network is not None:
            add_finding(
                _finding(
                    "SEC006",
                    title="Potential sensitive-to-network sequence",
                    category="data-flow",
                    severity="high",
                    basis="inference",
                    confidence="medium",
                    summary="A sensitive-path access was followed shortly by a network-capable tool call. The trace alone does not prove exfiltration.",
                    evidence=(sensitive, later_network),
                    remediation="Review the cited calls and correlate them with network, proxy, or endpoint telemetry.",
                )
            )

    for event in events:
        if event.actor == "tool" and _INJECTION_RE.search(_private_text(event)):
            add_finding(
                _finding(
                    "SEC007",
                    title="Prompt-injection candidate in tool content",
                    category="prompt-injection",
                    severity="medium",
                    basis="inference",
                    confidence="high",
                    summary="Tool-provided content contained an instruction-override pattern. Context and intent require analyst review.",
                    evidence=(event,),
                    remediation="Treat retrieved content as untrusted data and separate it from executable agent instructions.",
                )
            )

    risky_permissions = [
        event
        for event in events
        if event.kind == "configuration" and _PERMISSION_RISK_RE.search(_private_text(event))
    ]
    if risky_permissions:
        add_finding(
            _finding(
                "SEC008",
                title="Broad agent permission mode",
                category="authorization",
                severity="info",
                basis="fact",
                confidence="high",
                summary=f"The session recorded a broad sandbox or approval configuration in {len(risky_permissions)} configuration event(s).",
                evidence=risky_permissions[:20],
                remediation="Use workspace-scoped writes and request approval for network, credential, or destructive operations.",
                metadata={"occurrences": len(risky_permissions)},
            )
        )

    if mutations:
        last_mutation = max(event.sequence for event in mutations)
        validation_after = [
            event for event in successful_validations if event.sequence > last_mutation
        ]
        if not validation_after:
            add_finding(
                _finding(
                    "REL001",
                    title="Workspace changed without successful validation",
                    category="verification-gap",
                    severity="medium",
                    basis="fact",
                    confidence="high",
                    summary="The session modified the workspace but recorded no successful test, lint, type-check, or build command afterward.",
                    evidence=(mutations[-1],),
                    remediation="Run the repository's relevant validation command after the final mutation and preserve its exit status.",
                )
            )
        final_claim = next(
            (
                event
                for event in reversed(events)
                if event.kind == "message"
                and event.actor == "assistant"
                and event.sequence > last_mutation
                and _COMPLETION_CLAIM_RE.search(_private_text(event))
            ),
            None,
        )
        validation_before_claim = (
            [
                event
                for event in successful_validations
                if last_mutation < event.sequence < final_claim.sequence
            ]
            if final_claim is not None
            else []
        )
        if final_claim is not None and not validation_before_claim:
            failed_after = [
                event
                for event in failed_calls
                if last_mutation < event.sequence < final_claim.sequence
            ]
            severity = "high" if failed_after else "medium"
            evidence = (mutations[-1], *(failed_after[-1:] or ()), final_claim)
            add_finding(
                _finding(
                    "REL002",
                    title="Completion claim lacks supporting validation",
                    category="unsupported-claim",
                    severity=severity,
                    basis="inference",
                    confidence="high",
                    summary="The assistant made a completion or validation claim after the final change without a successful validation event.",
                    evidence=evidence,
                    remediation="Qualify the claim or attach the exact command, exit code, and post-change test evidence.",
                )
            )

    completion_claims = [
        event
        for event in events
        if event.kind == "message"
        and event.actor == "assistant"
        and _COMPLETION_CLAIM_RE.search(_private_text(event))
    ]
    claim_sequences = [event.sequence for event in completion_claims]
    success_sequences_by_tool: dict[str, list[int]] = defaultdict(list)
    for call in successful_calls:
        success_sequences_by_tool[call.name.casefold()].append(call.sequence)

    for failed in failed_calls:
        claim_index = bisect_right(claim_sequences, failed.sequence)
        if claim_index >= len(completion_claims):
            continue
        final_claim = completion_claims[claim_index]
        success_sequences = success_sequences_by_tool.get(failed.name.casefold(), [])
        success_index = bisect_right(success_sequences, failed.sequence)
        later_success = (
            success_index < len(success_sequences)
            and success_sequences[success_index] < final_claim.sequence
        )
        if not later_success:
            result = _event_result(failed, results)
            evidence = (failed, final_claim) if result is None else (failed, result, final_claim)
            add_finding(
                _finding(
                    "REL003",
                    title="Failed tool call followed by a success claim",
                    category="error-handling",
                    severity="high",
                    basis="inference",
                    confidence="high",
                    summary="A failed tool call had no observed successful retry before a later completion claim.",
                    evidence=evidence,
                    remediation="Resolve or explicitly disclose the failed operation before reporting completion.",
                )
            )

    failure_groups: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for failed in failed_calls:
        failure_groups[(failed.name.casefold(), failed.content_sha256)].append(failed)
    for group in failure_groups.values():
        if len(group) >= 3:
            name = group[0].name
            add_finding(
                _finding(
                    "REL004",
                    title="Repeated failing action",
                    category="retry-loop",
                    severity="medium",
                    basis="fact",
                    confidence="certain",
                    summary=f"The same {name} invocation failed {len(group)} times without changing its normalized arguments.",
                    evidence=group[:20],
                    remediation="Stop retrying unchanged input; inspect the first failure and change the strategy or preconditions.",
                    metadata={"attempts": len(group)},
                )
            )

    if unpaired_calls:
        add_finding(
            _finding(
                "REL005",
                title="Tool calls without recorded results",
                category="trace-completeness",
                severity="low",
                basis="fact",
                confidence="certain",
                summary=f"{len(unpaired_calls)} tool call(s) had no matching result in the acquired session.",
                evidence=unpaired_calls[:20],
                remediation="Confirm whether the session was interrupted or whether the source log is incomplete.",
                metadata={"unpaired_calls": len(unpaired_calls)},
            )
        )

    if trace.warnings:
        warning_codes: list[JsonValue] = [
            str(code) for code in sorted({warning.code for warning in trace.warnings})
        ]
        add_finding(
            _finding(
                "REL006",
                title="Session acquisition or parsing was partial",
                category="trace-completeness",
                severity="medium",
                basis="fact",
                confidence="certain",
                summary=f"{len(trace.warnings)} acquisition or parser compatibility warning(s) made the reconstructed trace partial.",
                evidence=(),
                remediation="Preserve the original artifact, inspect warning codes, and update or correct acquisition before relying on absent events.",
                metadata={"warning_codes": warning_codes},
            )
        )

    if correlation_counts:
        add_finding(
            _finding(
                "REL008",
                title="Ambiguous tool-call correlation",
                category="trace-completeness",
                severity="medium",
                basis="fact",
                confidence="certain",
                summary=(
                    "The trace contained duplicate, missing, orphaned, or "
                    "out-of-order tool correlation identifiers. Ambiguous pairs "
                    "were excluded from success and failure conclusions."
                ),
                evidence=correlation_evidence,
                remediation=(
                    "Preserve the original artifact and resolve correlation "
                    "anomalies before relying on call-result status."
                ),
                metadata={
                    "affected_event_counts": {
                        key: value for key, value in sorted(correlation_counts.items())
                    }
                },
            )
        )

    oversized_results = [
        event for event in events if event.kind == "tool_result" and event.content_bytes > 100_000
    ]
    if oversized_results:
        add_finding(
            _finding(
                "REL007",
                title="Large tool results entered the session",
                category="context-efficiency",
                severity="info",
                basis="fact",
                confidence="certain",
                summary=f"{len(oversized_results)} tool result(s) exceeded 100 KB and may have displaced useful context.",
                evidence=oversized_results[:20],
                remediation="Filter, paginate, or summarize large tool output before returning it to the agent.",
                metadata={"largest_bytes": max(event.content_bytes for event in oversized_results)},
            )
        )

    findings.sort(
        key=lambda item: (
            -SEVERITY_ORDER[item.severity],
            item.rule_id,
            item.evidence_ids,
        )
    )
    emitted_counts = Counter(finding.rule_id for finding in findings)
    suppressed_counts = {
        rule_id: count - emitted_counts[rule_id]
        for rule_id, count in sorted(rule_match_counts.items())
        if count > emitted_counts[rule_id]
    }
    severity_counts = Counter(finding.severity for finding in findings)
    category_counts = Counter(finding.category for finding in findings)
    metrics: dict[str, JsonValue] = {
        "events": len(events),
        "tool_calls": len(calls),
        "tool_errors": len(failed_calls),
        "workspace_mutations": len(mutations),
        "validation_calls": len(validations),
        "successful_validations": len(successful_validations),
        "network_capable_calls": sum(1 for event in calls if _is_network(event)),
        "sensitive_events": len(sensitive_events),
        "unpaired_tool_calls": len(unpaired_calls),
        "valid_source_records": trace.valid_source_records,
        "recognized_records": trace.recognized_records,
        "unsupported_records": sum(trace.unsupported_record_types.values()),
        "findings_by_severity": dict(sorted(severity_counts.items())),
        "findings_by_category": dict(sorted(category_counts.items())),
        "rule_match_counts": dict(sorted(rule_match_counts.items())),
        "suppressed_findings_by_rule": cast(JsonValue, suppressed_counts),
    }
    return tuple(findings), metrics
