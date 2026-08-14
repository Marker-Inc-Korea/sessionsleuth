"""SessionSleuth command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from . import __version__
from .analysis import RULE_CATALOG, SEVERITY_ORDER
from .calibration import (
    calibration_template,
    render_calibration_text,
    score_calibration_suite,
)
from .ci_evidence import (
    ci_status_document,
    create_ci_evidence,
    hmac_key_id,
    parse_check_specs,
    render_ci_status_text,
    verify_and_store_ci_evidence,
)
from .ci_trust import (
    load_ci_trust,
    make_ci_trust_issuer,
    trust_policy_document,
    write_ci_trust,
)
from .comparison import compare_reports, load_or_analyze, render_comparison_text
from .compatibility import assess_compatibility, render_compatibility_text
from .contracts import render_schema, schema_names
from .current_workflow import render_verify_current_text, verify_current_workspace
from .dashboard import build_dashboard, render_dashboard_html, render_dashboard_text
from .delegation import (
    DelegationError,
    create_goal,
    delegation_inbox,
    load_goal,
    read_goal_file,
    render_inbox_text,
    render_review_text,
    review_goal,
)
from .demo import render_demo_text, run_demo
from .discovery import current_codex_session, latest_session
from .doctor import render_doctor_text, run_doctor
from .evidence_case import (
    build_evidence_case,
    evidence_case_review_summary,
    render_case_text,
    render_case_verification_text,
    verify_evidence_case,
)
from .gate_policy import (
    load_policy,
    load_policy_file,
    policy_document,
    write_suggested_policy,
)
from .gate_state import (
    discover_evidence_ledgers,
    git_head,
    latest_receipt,
    resolve_workspace,
)
from .hooks import HOOK_INTEGRATION_ID, MAX_HOOK_INPUT_BYTES, handle_hook
from .installer import (
    detected_agents,
    hook_status,
    install_hooks,
    uninstall_hooks,
)
from .integrity import load_hmac_key, source_matches, verify_report
from .jsonutil import StrictJsonError, loads_strict
from .ontology import (
    build_forensics_ontology,
    load_forensics_ontology,
    query_forensics_ontology,
    render_ontology_query_text,
    render_ontology_text,
)
from .parsers import parse_session
from .permission_evidence import (
    render_permission_evidence_text,
    verify_permission_regression,
)
from .policy_audit import (
    DEFAULT_MAX_TRACKED_FILES,
    audit_policy_coverage,
    render_policy_audit_text,
)
from .policy_replay import render_policy_replay_text, replay_gate_policy
from .reporting import (
    build_report,
    render_html,
    render_json,
    render_markdown,
    render_text,
)
from .requirement_proof import (
    build_proof_plan_from_audit,
    load_proof_plan,
    load_proof_receipt,
    render_proof_plan_text,
    render_proof_receipt_text,
    render_proof_verification_text,
    verify_proof_plan,
    verify_proof_receipt,
)
from .session_goals import (
    audit_sessions,
    discover_session_audits,
    load_session_audit,
    render_session_audit_text,
)
from .storage import load_report, write_output, write_report_bundle

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INPUT = 2
EXIT_INTEGRITY = 3


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sessionsleuth",
        description="Forensics and independent completion review for AI coding agents.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser(
        "demo",
        help="run a fast synthetic missed-requirement demonstration",
    )
    demo.add_argument("--format", choices=("text", "json"), default="text")

    initialize = subparsers.add_parser(
        "init",
        help="initialize an advisory policy and native agent hooks",
    )
    initialize.add_argument(
        "--agent",
        choices=("auto", "claude", "claude-code", "codex"),
        default="auto",
    )
    initialize.add_argument("--scope", choices=("project", "user"), default="project")
    initialize.add_argument("--mode", choices=("advisory", "enforce"), default="advisory")
    initialize.add_argument(
        "--session-audit",
        choices=("off", "advisory", "enforce"),
        default="off",
    )
    initialize.add_argument(
        "--session-reviewer",
        choices=("auto", "codex", "claude-code", "consensus"),
        default="auto",
    )
    initialize.add_argument("--session-max-retries", type=int, default=2)
    initialize.add_argument("--dry-run", action="store_true")
    initialize.add_argument("--format", choices=("text", "json"), default="text")

    inspect = subparsers.add_parser("inspect", help="analyze one local session artifact")
    inspect.add_argument("source", nargs="?", help="Claude Code or Codex JSONL artifact")
    inspect.add_argument("--last", action="store_true", help="use the newest discovered session")
    inspect.add_argument("--agent", choices=("auto", "claude-code", "codex"), default="auto")
    inspect.add_argument("--include-subagents", action="store_true")
    inspect.add_argument("--output", metavar="DIRECTORY", help="write JSON, Markdown, and HTML bundle")
    inspect.add_argument("--format", choices=("text", "json", "markdown", "html"), default="text")
    inspect.add_argument("--hmac-key-file", help="optional mode-0600 key used to seal the report")
    inspect.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high", "critical"),
        default="none",
        help="return exit 1 when a finding meets this threshold",
    )

    doctor = subparsers.add_parser("doctor", help="check local discovery and parser compatibility")
    doctor.add_argument("--format", choices=("text", "json"), default="text")

    compatibility = subparsers.add_parser(
        "compatibility",
        help="sample recent sessions for parser format regressions",
    )
    compatibility.add_argument(
        "--agent",
        choices=("auto", "claude-code", "codex"),
        default="auto",
    )
    compatibility.add_argument("--sample-count", type=int, default=5)
    compatibility.add_argument("--minimum-coverage", type=float, default=0.8)
    compatibility.add_argument("--fail-on-partial", action="store_true")
    compatibility.add_argument("--format", choices=("text", "json"), default="text")

    compare = subparsers.add_parser("compare", help="compare two reports or session artifacts")
    compare.add_argument("left")
    compare.add_argument("right")
    compare.add_argument("--format", choices=("text", "json"), default="text")
    compare.add_argument("--output", help="write comparison without overwriting")
    compare.add_argument("--left-hmac-key-file", help="key for a sealed left report")
    compare.add_argument("--right-hmac-key-file", help="key for a sealed right report")

    verify = subparsers.add_parser("verify", help="verify a JSON report and optional source artifact")
    verify.add_argument("report")
    verify.add_argument("--source", help="original JSONL artifact to hash-check")
    verify.add_argument("--hmac-key-file", help="key required by HMAC-sealed reports")
    verify.add_argument("--format", choices=("text", "json"), default="text")

    rules = subparsers.add_parser("rules", help="list deterministic forensic rules")
    rules.add_argument("--format", choices=("text", "json"), default="text")

    schema = subparsers.add_parser("schema", help="print a bundled JSON Schema contract")
    schema.add_argument("name", choices=schema_names())

    setup = subparsers.add_parser("setup", help="install native evidence-gate hooks")
    setup.add_argument(
        "--agent",
        choices=("auto", "claude", "claude-code", "codex"),
        default="auto",
    )
    setup.add_argument("--scope", choices=("project", "user"), default="project")
    setup.add_argument("--mode", choices=("advisory", "enforce"), default="advisory")
    setup.add_argument(
        "--session-audit",
        choices=("off", "advisory", "enforce"),
        default="off",
        help="opt-in independent requirement audit at Stop",
    )
    setup.add_argument(
        "--session-reviewer",
        choices=("auto", "codex", "claude-code", "consensus"),
        default="auto",
        help="reviewer policy for automatic completion audits",
    )
    setup.add_argument(
        "--session-max-retries",
        type=int,
        default=2,
        help="bounded semantic repair attempts before NEEDS_REVIEW",
    )
    setup.add_argument("--skip-policy", action="store_true")
    setup.add_argument("--dry-run", action="store_true")
    setup.add_argument("--format", choices=("text", "json"), default="text")

    uninstall = subparsers.add_parser("uninstall", help="remove only SessionSleuth hooks")
    uninstall.add_argument(
        "--agent",
        choices=("auto", "claude", "claude-code", "codex"),
        default="auto",
    )
    uninstall.add_argument("--scope", choices=("project", "user"), default="project")
    uninstall.add_argument("--dry-run", action="store_true")
    uninstall.add_argument("--format", choices=("text", "json"), default="text")

    status = subparsers.add_parser("status", help="show hook installation and latest gate receipt")
    status.add_argument(
        "--agent",
        choices=("auto", "claude", "claude-code", "codex"),
        default="auto",
    )
    status.add_argument("--scope", choices=("project", "user"), default="project")
    status.add_argument("--state-dir", help=argparse.SUPPRESS)
    status.add_argument("--format", choices=("text", "json"), default="text")

    review = subparsers.add_parser(
        "review",
        help="independently verify a delegated coding goal",
    )
    goal_source = review.add_mutually_exclusive_group(required=True)
    goal_source.add_argument("--goal", help="delegated objective to verify")
    goal_source.add_argument("--goal-file", help="UTF-8 file containing the objective")
    goal_source.add_argument("--goal-id", help="re-run a previously recorded goal")
    review.add_argument("--title", help="short inbox title for a new goal")
    review.add_argument(
        "--criterion",
        action="append",
        default=[],
        help="explicit completion criterion; repeat for multiple criteria",
    )
    review.add_argument(
        "--constraint",
        action="append",
        default=[],
        help="delegation constraint; repeat for multiple constraints",
    )
    review.add_argument(
        "--worker",
        choices=("auto", "codex", "claude", "claude-code", "unknown"),
        default="auto",
        help="implementation agent; auto detects the current agent environment",
    )
    review.add_argument(
        "--reviewer",
        choices=("auto", "codex", "claude", "claude-code", "consensus"),
        default="auto",
        help="fresh read-only reviewer; consensus requires Codex and Claude",
    )
    review.add_argument("--model", help="optional reviewer model override")
    review.add_argument("--timeout", type=int, default=600, help="review timeout in seconds")
    review.add_argument(
        "--max-budget-usd",
        type=float,
        default=2.0,
        help="Claude review budget cap; ignored by Codex",
    )
    review.add_argument("--state-dir", help=argparse.SUPPRESS)
    review.add_argument(
        "--evidence-case",
        help="verified completion evidence case bound to the current workspace",
    )
    review.add_argument(
        "--evidence-case-hmac-key-file",
        help="external HMAC key required when the supplied case is sealed",
    )
    review.add_argument("--format", choices=("text", "json"), default="text")

    audit_session = subparsers.add_parser(
        "audit-session",
        help="recover session requirements and verify the current workspace",
    )
    audit_session.add_argument(
        "source",
        nargs="*",
        help="ordered Claude Code or Codex JSONL artifacts",
    )
    audit_session.add_argument(
        "--current",
        action="store_true",
        help="use the exact active Codex artifact identified by CODEX_THREAD_ID",
    )
    audit_session.add_argument(
        "--workspace",
        default=".",
        help="Git or bounded non-Git workspace to verify (default: current directory)",
    )
    audit_session.add_argument(
        "--agent",
        choices=("auto", "claude-code", "codex"),
        default="auto",
        help="session artifact parser",
    )
    audit_session.add_argument(
        "--extractor",
        choices=("auto", "codex", "claude", "claude-code"),
        default="auto",
        help="fresh agent used to reconstruct the requirement ledger",
    )
    audit_session.add_argument(
        "--reviewer",
        choices=("auto", "codex", "claude", "claude-code", "consensus"),
        default="auto",
        help="fresh read-only agent used to verify active requirements",
    )
    audit_session.add_argument("--extractor-model", help="optional extractor model")
    audit_session.add_argument("--reviewer-model", help="optional reviewer model")
    audit_session.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="timeout for each agent invocation in seconds",
    )
    audit_session.add_argument(
        "--max-budget-usd",
        type=float,
        default=2.0,
        help="per-invocation Claude budget cap; ignored by Codex",
    )
    audit_session.add_argument("--state-dir", help=argparse.SUPPRESS)
    audit_session.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
    )

    verify_current = subparsers.add_parser(
        "verify-current",
        help="auto-select this workspace's session and verify it end to end",
    )
    verify_current.add_argument(
        "--workspace",
        default=".",
        help="Git or bounded non-Git workspace to verify",
    )
    verify_current.add_argument(
        "--source",
        action="append",
        default=[],
        help="exact session JSONL override; repeat for ordered sources",
    )
    verify_current.add_argument(
        "--agent",
        choices=("auto", "claude-code", "codex"),
        default="auto",
    )
    verify_current.add_argument(
        "--extractor",
        choices=("auto", "codex", "claude", "claude-code"),
        default="auto",
    )
    verify_current.add_argument(
        "--reviewer",
        choices=("auto", "codex", "claude", "claude-code", "consensus"),
        default="auto",
    )
    verify_current.add_argument("--extractor-model")
    verify_current.add_argument("--reviewer-model")
    verify_current.add_argument("--timeout", type=int, default=600)
    verify_current.add_argument("--max-budget-usd", type=float, default=2.0)
    verify_current.add_argument("--max-scan", type=int, default=200)
    verify_current.add_argument(
        "--exclude-last-user-message",
        action="store_true",
        help="exclude a final meta-request that only asks SessionSleuth to run",
    )
    verify_current.add_argument("--state-dir", help=argparse.SUPPRESS)
    verify_current.add_argument("--format", choices=("text", "json"), default="text")

    inbox = subparsers.add_parser(
        "inbox",
        help="show delegated work that is verified or needs follow-up",
    )
    inbox.add_argument("--state-dir", help=argparse.SUPPRESS)
    inbox.add_argument("--format", choices=("text", "json"), default="text")

    dashboard = subparsers.add_parser(
        "dashboard",
        help="aggregate completion state across selected workspaces",
    )
    dashboard.add_argument(
        "--workspace",
        action="append",
        default=[],
        help="workspace to include; repeat for multiple projects (default: current)",
    )
    dashboard.add_argument("--show-paths", action="store_true")
    dashboard.add_argument(
        "--fail-on-open",
        action="store_true",
        help="return exit 1 when failed, pending, or needs-review work exists",
    )
    dashboard.add_argument("--state-dir", help=argparse.SUPPRESS)
    dashboard.add_argument("--format", choices=("text", "json", "html"), default="text")
    dashboard.add_argument("--output", help="write JSON or HTML without overwriting")

    ontology = subparsers.add_parser(
        "ontology",
        help="build or query an agent-forensics evidence graph",
    )
    ontology_actions = ontology.add_subparsers(dest="ontology_action", required=True)
    ontology_build = ontology_actions.add_parser(
        "build",
        help="build a versioned graph from integrity-checked SessionSleuth state",
    )
    ontology_build.add_argument(
        "--workspace",
        action="append",
        default=[],
        help="workspace to include; repeat for multiple projects (default: current)",
    )
    ontology_build.add_argument(
        "--audit",
        action="append",
        default=[],
        help="additional exported session-audit JSON; repeat as needed",
    )
    ontology_build.add_argument(
        "--include-content",
        action="store_true",
        help="include goal, requirement, summary, and evidence text",
    )
    ontology_build.add_argument(
        "--show-paths",
        action="store_true",
        help="include selected workspace paths",
    )
    ontology_build.add_argument("--state-dir", help=argparse.SUPPRESS)
    ontology_build.add_argument("--format", choices=("text", "json"), default="text")
    ontology_build.add_argument("--output", help="write graph JSON without overwriting")
    ontology_query = ontology_actions.add_parser(
        "query",
        help="query a previously built graph without invoking an LLM",
    )
    ontology_query.add_argument("graph", help="agent-forensics ontology JSON")
    ontology_query.add_argument("--node-type", action="append", default=[])
    ontology_query.add_argument("--status", action="append", default=[])
    ontology_query.add_argument("--predicate", action="append", default=[])
    ontology_query.add_argument("--related-to")
    ontology_query.add_argument("--open-requirements", action="store_true")
    ontology_query.add_argument(
        "--stale-only",
        action="store_true",
        help="return evidence invalidated by the current workspace snapshot",
    )
    ontology_query.add_argument(
        "--since",
        help="return nodes created at or after an ISO-8601 timestamp",
    )
    ontology_query.add_argument(
        "--reverification-plan",
        action="store_true",
        help="return stale requirements, reviews, gate evidence, and check IDs",
    )
    ontology_query.add_argument("--format", choices=("text", "json"), default="text")
    ontology_query.add_argument("--output", help="write query result without overwriting")

    evidence_case = subparsers.add_parser(
        "case",
        help="build or verify a portable completion evidence bundle",
    )
    case_actions = evidence_case.add_subparsers(dest="case_action", required=True)
    case_build = case_actions.add_parser(
        "build",
        help="bind retained evidence and release artifacts to current workspace state",
    )
    case_build.add_argument("--workspace", default=".")
    case_build.add_argument("--output", required=True)
    case_build.add_argument(
        "--artifact",
        action="append",
        default=[],
        metavar="ROLE=PATH",
        help="copy and hash an explicit release artifact; repeat as needed",
    )
    case_build.add_argument("--hmac-key-file")
    case_build.add_argument("--state-dir", help=argparse.SUPPRESS)
    case_build.add_argument("--format", choices=("text", "json"), default="text")
    case_verify = case_actions.add_parser(
        "verify",
        help="verify case integrity and optional current workspace binding",
    )
    case_verify.add_argument("case")
    case_verify.add_argument("--workspace")
    case_verify.add_argument("--hmac-key-file")
    case_verify.add_argument("--format", choices=("text", "json"), default="text")

    proof = subparsers.add_parser(
        "proof",
        help="map active requirements to deterministic completion evidence",
    )
    proof_actions = proof.add_subparsers(dest="proof_action", required=True)
    proof_init = proof_actions.add_parser(
        "init",
        help="create a workspace-bound proof plan from a session audit",
    )
    proof_init.add_argument("--audit", help="explicit session-audit JSON; defaults to latest")
    proof_init.add_argument("--workspace", default=".")
    proof_init.add_argument("--state-dir", help=argparse.SUPPRESS)
    proof_init.add_argument(
        "--proof",
        action="append",
        default=[],
        metavar="R1=KIND:TARGET",
        help="attach a safe proof; repeat for multiple proofs",
    )
    proof_init.add_argument("--output", required=True)
    proof_init.add_argument("--format", choices=("text", "json"), default="text")
    proof_verify = proof_actions.add_parser(
        "verify",
        help="evaluate a proof plan against the current workspace",
    )
    proof_verify.add_argument("plan")
    proof_verify.add_argument("--workspace", default=".")
    proof_verify.add_argument("--audit", help="explicit source session audit")
    proof_verify.add_argument("--state-dir", help=argparse.SUPPRESS)
    proof_verify.add_argument(
        "--run-trusted-policy-checks",
        action="store_true",
        help="execute only check IDs resolved from the trusted project gate policy",
    )
    proof_verify.add_argument("--timeout", type=int, default=300)
    proof_verify.add_argument("--output")
    proof_verify.add_argument("--format", choices=("text", "json"), default="text")
    proof_receipt_verify = proof_actions.add_parser(
        "receipt-verify",
        help="verify receipt integrity and optional plan/workspace binding",
    )
    proof_receipt_verify.add_argument("receipt")
    proof_receipt_verify.add_argument("--plan")
    proof_receipt_verify.add_argument("--workspace")
    proof_receipt_verify.add_argument("--format", choices=("text", "json"), default="text")

    permission = subparsers.add_parser(
        "permission-evidence",
        help="verify trace-derived permission regression evidence",
    )
    permission_actions = permission.add_subparsers(
        dest="permission_action", required=True
    )
    permission_verify = permission_actions.add_parser(
        "verify",
        help="bind an Agent Permission Profiler replay to the current workspace",
    )
    permission_verify.add_argument("--case", required=True)
    permission_verify.add_argument("--policy", required=True)
    permission_verify.add_argument("--simulation", required=True)
    permission_verify.add_argument("--workspace", default=".")
    permission_verify.add_argument("--output", required=True)
    permission_verify.add_argument(
        "--format", choices=("text", "json"), default="text"
    )

    calibrate = subparsers.add_parser(
        "calibrate",
        help="create or score a human-labelled session-audit cohort",
    )
    calibration_actions = calibrate.add_subparsers(
        dest="calibration_action",
        required=True,
    )
    calibration_template_parser = calibration_actions.add_parser(
        "template",
        help="create a cohort labelling template from session audits",
    )
    calibration_template_parser.add_argument("audit", nargs="+")
    calibration_template_parser.add_argument("--suite-id", required=True)
    calibration_template_parser.add_argument("--output", required=True)
    calibration_score = calibration_actions.add_parser(
        "score",
        help="score reviewed cohort labels and enforce thresholds",
    )
    calibration_score.add_argument("suite")
    calibration_score.add_argument("--output")
    calibration_score.add_argument("--format", choices=("text", "json"), default="text")

    policy = subparsers.add_parser(
        "policy",
        help="initialize, validate, audit, or replay a gate policy",
    )
    policy.add_argument(
        "action",
        choices=("init", "show", "validate", "audit", "replay"),
    )
    policy.add_argument("--mode", choices=("advisory", "enforce"), default="advisory")
    policy.add_argument(
        "--session-audit",
        choices=("off", "advisory", "enforce"),
        default="off",
        help="session-audit mode for a newly initialized policy",
    )
    policy.add_argument(
        "--session-reviewer",
        choices=("auto", "codex", "claude-code", "consensus"),
        default="auto",
    )
    policy.add_argument("--session-max-retries", type=int, default=2)
    policy.add_argument("--dry-run", action="store_true")
    policy.add_argument("--format", choices=("text", "json"), default="text")
    policy.add_argument(
        "--show-paths",
        action="store_true",
        help="include bounded raw path samples in policy audit output",
    )
    policy.add_argument(
        "--fail-on-fallback",
        action="store_true",
        help="return exit 1 when policy audit finds generic fallback paths",
    )
    policy.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_MAX_TRACKED_FILES,
        help="maximum tracked paths accepted by policy audit",
    )
    policy.add_argument("--baseline", help="explicit baseline policy for replay")
    policy.add_argument("--candidate", help="explicit candidate policy for replay")
    policy.add_argument(
        "--ledger",
        action="append",
        help="hash-chained events.jsonl to replay; defaults to current workspace state",
    )
    policy.add_argument("--state-dir", help="private state root used for replay discovery")
    policy.add_argument(
        "--fail-on-change",
        action="store_true",
        help="return exit 1 when a replayed decision changes",
    )
    policy.add_argument(
        "--fail-on-indeterminate",
        action="store_true",
        help="return exit 1 when a replay cannot produce an exact decision",
    )

    ci = subparsers.add_parser("ci", help="create and verify commit-bound CI evidence")
    ci_actions = ci.add_subparsers(dest="ci_action", required=True)

    ci_trust = ci_actions.add_parser("trust-init", help="create one CI trust issuer")
    ci_trust.add_argument("--issuer", required=True)
    ci_trust.add_argument(
        "--kind",
        choices=("github-attestation", "hmac-sha256"),
        required=True,
    )
    ci_trust.add_argument(
        "--provider",
        choices=("generic", "github-actions", "gitlab-ci"),
    )
    ci_trust.add_argument("--repository", required=True)
    ci_trust.add_argument("--check-id", action="append", required=True)
    ci_trust.add_argument("--max-age-seconds", type=int, default=86_400)
    ci_trust.add_argument("--hmac-key-file")
    ci_trust.add_argument("--signer-workflow")
    ci_trust.add_argument("--source-ref")
    ci_trust.add_argument("--require-protected-ref", action="store_true")
    ci_trust.add_argument("--allow-self-hosted-runners", action="store_true")
    ci_trust.add_argument("--dry-run", action="store_true")
    ci_trust.add_argument("--format", choices=("text", "json"), default="text")

    ci_emit = ci_actions.add_parser("emit", help="write a bounded CI evidence artifact")
    ci_emit.add_argument("--check", action="append", required=True)
    ci_emit.add_argument(
        "--provider",
        choices=("auto", "generic", "github-actions", "gitlab-ci"),
        default="auto",
    )
    ci_emit.add_argument("--repository")
    ci_emit.add_argument("--commit")
    ci_emit.add_argument("--run-id")
    ci_emit.add_argument("--run-attempt")
    ci_emit.add_argument("--ref")
    ci_emit.add_argument("--hmac-key-file")
    ci_emit.add_argument("--output", required=True)
    ci_emit.add_argument("--format", choices=("text", "json"), default="text")

    ci_verify = ci_actions.add_parser("verify", help="verify and privately import CI evidence")
    ci_verify.add_argument("evidence")
    ci_verify.add_argument("--issuer", required=True)
    ci_verify.add_argument("--hmac-key-file")
    ci_verify.add_argument("--bundle")
    ci_verify.add_argument("--state-dir")
    ci_verify.add_argument("--format", choices=("text", "json"), default="text")

    ci_status = ci_actions.add_parser("status", help="show valid CI evidence for current commit")
    ci_status.add_argument("--state-dir")
    ci_status.add_argument("--format", choices=("text", "json"), default="text")

    hook = subparsers.add_parser("hook", help=argparse.SUPPRESS)
    hook.add_argument("--agent", choices=("claude-code", "codex"), required=True)
    hook.add_argument("--integration", default=HOOK_INTEGRATION_ID, help=argparse.SUPPRESS)
    hook.add_argument("--state-dir", help=argparse.SUPPRESS)
    return parser


def _inspect(args: argparse.Namespace) -> int:
    if args.source and args.last:
        raise ValueError("provide a source path or --last, not both")
    source = Path(args.source).expanduser() if args.source else None
    agent = args.agent
    if source is None:
        candidate = latest_session(
            agent=agent,
            include_subagents=bool(args.include_subagents),
        )
        source = candidate.path
        if agent == "auto":
            agent = candidate.agent
    trace = parse_session(source, agent=agent)
    key = load_hmac_key(args.hmac_key_file) if args.hmac_key_file else None
    report = build_report(trace, hmac_key=key)
    if args.output:
        output = write_report_bundle(args.output, report)
        print(f"Report bundle written: {output}")
        print(render_text(report), end="")
    else:
        renderers = {
            "text": render_text,
            "json": render_json,
            "markdown": render_markdown,
            "html": render_html,
        }
        print(renderers[args.format](report), end="")
    if args.fail_on == "none":
        return EXIT_OK
    findings = report.to_dict().get("findings")
    threshold = SEVERITY_ORDER[args.fail_on]
    if isinstance(findings, list) and any(
        isinstance(item, Mapping)
        and SEVERITY_ORDER.get(str(item.get("severity")), -1) >= threshold
        for item in findings
    ):
        return EXIT_FINDINGS
    return EXIT_OK


def _doctor(args: argparse.Namespace) -> int:
    result = run_doctor()
    output = (
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_doctor_text(result)
    )
    print(output, end="")
    return EXIT_INPUT if result.get("status") == "fail" else EXIT_OK


def _compatibility(args: argparse.Namespace) -> int:
    result = assess_compatibility(
        agent=args.agent,
        sample_count=args.sample_count,
        minimum_coverage=args.minimum_coverage,
        fail_on_partial=bool(args.fail_on_partial),
    )
    output = (
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_compatibility_text(result)
    )
    print(output, end="")
    return EXIT_OK if result["status"] == "pass" else EXIT_FINDINGS


def _compare(args: argparse.Namespace) -> int:
    left_key = load_hmac_key(args.left_hmac_key_file) if args.left_hmac_key_file else None
    right_key = load_hmac_key(args.right_hmac_key_file) if args.right_hmac_key_file else None
    result = compare_reports(
        load_or_analyze(args.left, key=left_key),
        load_or_analyze(args.right, key=right_key),
        left_key=left_key,
        right_key=right_key,
    )
    output = (
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_comparison_text(result)
    )
    if args.output:
        write_output(args.output, output)
        print(f"Comparison written: {args.output}")
    else:
        print(output, end="")
    return EXIT_OK


def _verify(args: argparse.Namespace) -> int:
    report = load_report(args.report)
    key = load_hmac_key(args.hmac_key_file) if args.hmac_key_file else None
    valid, issues = verify_report(report, key=key)
    source_valid: bool | None = None
    if args.source:
        integrity = report.get("integrity")
        expected = integrity.get("source_sha256") if isinstance(integrity, Mapping) else None
        source_valid = isinstance(expected, str) and source_matches(args.source, expected)
        if not source_valid:
            issues = (*issues, "source_digest_mismatch")
            valid = False
    result = {
        "schema": "sessionsleuth.verification.v1",
        "status": "verified" if valid else "failed",
        "issues": list(issues),
        "source_verified": source_valid,
        "scope": "internal-integrity-not-source-authenticity",
    }
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    elif valid:
        print("VERIFIED: report integrity is intact.")
        if source_valid:
            print("VERIFIED: source SHA-256 matches the report.")
        print("Scope: internal integrity; source producer authenticity is not established.")
    else:
        print(f"FAILED: {', '.join(issues)}")
    return EXIT_OK if valid else EXIT_INTEGRITY


def _rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps(RULE_CATALOG, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        for item in RULE_CATALOG:
            print(f"{item['rule_id']}  {item['category']:<24} {item['title']}")
    return EXIT_OK


def _schema(args: argparse.Namespace) -> int:
    print(render_schema(args.name), end="")
    return EXIT_OK


def _demo(args: argparse.Namespace) -> int:
    result = run_demo()
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_demo_text(result), end="")
    # The synthetic case intentionally contains a failure; the demo itself succeeded.
    return EXIT_OK


def _selected_agents(value: str, *, installed_only: bool) -> tuple[str, ...]:
    if value == "auto":
        agents = detected_agents() if installed_only else ("claude-code", "codex")
        if not agents:
            raise ValueError("no supported Claude Code or Codex executable was detected")
        return agents
    return ("claude-code" if value == "claude" else value,)


def _print_operation(value: Mapping[str, object], *, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))
        return
    action = str(value.get("action", "operation")).upper()
    results = value.get("integrations")
    if isinstance(results, list):
        for result in results:
            if not isinstance(result, Mapping):
                continue
            state = "changed" if result.get("changed") else "unchanged"
            print(f"{action}: {result.get('agent')} {state}: {result.get('config_path')}")
            if result.get("backup_path"):
                print(f"  backup: {result.get('backup_path')}")
    policy = value.get("policy")
    if isinstance(policy, Mapping):
        state = "created" if policy.get("changed") else "existing"
        print(f"POLICY: {state}: {policy.get('path')}")
    if value.get("trust_required") is True:
        print("TRUST: restart the agent and approve the project directory and hook definition.")


def _configure_hooks(
    args: argparse.Namespace,
    *,
    action: str,
    schema: str,
) -> dict[str, object]:
    workspace = resolve_workspace(Path.cwd())
    policy_result: dict[str, object] | None = None
    skip_policy = bool(getattr(args, "skip_policy", False))
    if skip_policy and args.session_audit != "off":
        raise ValueError("--session-audit requires policy setup")
    if args.session_audit == "off" and (
        args.session_reviewer != "auto" or args.session_max_retries != 2
    ):
        raise ValueError("session reviewer and retries require --session-audit")
    if not skip_policy:
        path, policy, changed = write_suggested_policy(
            workspace,
            mode=args.mode,
            session_audit_mode=args.session_audit,
            session_audit_reviewer=args.session_reviewer,
            session_audit_max_retries=args.session_max_retries,
            dry_run=bool(args.dry_run),
        )
        if (
            args.session_audit != "off"
            and (
                policy.session_audit.mode != args.session_audit
                or policy.session_audit.reviewer != args.session_reviewer
                or policy.session_audit.max_retries != args.session_max_retries
            )
        ):
            raise ValueError(
                "the existing policy has different session_audit settings; "
                "review and update .sessionsleuth/policy.json explicitly"
            )
        policy_result = {
            "path": str(path),
            "changed": changed,
            "mode": policy.mode,
            "session_audit_mode": policy.session_audit.mode,
            "sha256": policy.sha256,
        }
    integrations = [
        install_hooks(
            agent,
            scope=args.scope,
            workspace=workspace,
            dry_run=bool(args.dry_run),
        ).to_dict()
        for agent in _selected_agents(args.agent, installed_only=True)
    ]
    return {
        "schema": schema,
        "action": f"{action}-dry-run" if args.dry_run else action,
        "workspace": str(workspace),
        "integrations": integrations,
        "policy": policy_result,
        "trust_required": True,
    }


def _setup(args: argparse.Namespace) -> int:
    result = _configure_hooks(
        args,
        action="setup",
        schema="sessionsleuth.setup-result.v1",
    )
    _print_operation(result, output_format=args.format)
    return EXIT_OK


def _init(args: argparse.Namespace) -> int:
    result = _configure_hooks(
        args,
        action="init",
        schema="sessionsleuth.init-result.v1",
    )
    result["semantic_session_audit"] = args.session_audit
    result["next_steps"] = [
        "Restart the selected agent and approve the project hook definition.",
        "Run sessionsleuth verify-current --workspace . when you want an independent semantic audit.",
        "Run sessionsleuth proof init after an audit to attach deterministic evidence.",
    ]
    _print_operation(result, output_format=args.format)
    if args.format == "text":
        print(f"SEMANTIC SESSION AUDIT: {str(args.session_audit).upper()}")
        print("NEXT: restart the agent, then run:")
        print("  sessionsleuth verify-current --workspace .")
        print("No model is called automatically when semantic session audit is OFF.")
    return EXIT_OK


def _uninstall(args: argparse.Namespace) -> int:
    workspace = resolve_workspace(Path.cwd())
    integrations = [
        uninstall_hooks(
            agent,
            scope=args.scope,
            workspace=workspace,
            dry_run=bool(args.dry_run),
        ).to_dict()
        for agent in _selected_agents(args.agent, installed_only=False)
    ]
    result: dict[str, object] = {
        "schema": "sessionsleuth.setup-result.v1",
        "action": "uninstall-dry-run" if args.dry_run else "uninstall",
        "workspace": str(workspace),
        "integrations": integrations,
        "policy_retained": True,
    }
    _print_operation(result, output_format=args.format)
    return EXIT_OK


def _status(args: argparse.Namespace) -> int:
    workspace = resolve_workspace(Path.cwd())
    integrations = [
        hook_status(agent, scope=args.scope, workspace=workspace)
        for agent in _selected_agents(args.agent, installed_only=False)
    ]
    receipt = latest_receipt(workspace, root=args.state_dir)
    result = {
        "schema": "sessionsleuth.gate-status.v1",
        "workspace": str(workspace),
        "integrations": integrations,
        "latest_receipt": receipt,
    }
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return EXIT_OK
    for item in integrations:
        state = "installed" if item["installed"] else "not-installed"
        print(f"{item['agent']}: {state} ({item['config_path']})")
    if receipt is None:
        print("Latest gate receipt: none")
    else:
        print(f"Latest gate receipt: {str(receipt.get('verdict', 'unknown')).upper()}")
        reasons = receipt.get("reason_codes")
        if isinstance(reasons, list) and reasons:
            print(f"Reasons: {', '.join(str(item) for item in reasons)}")
        print(f"Policy SHA-256: {receipt.get('policy_sha256')}")
    return EXIT_OK


def _review(args: argparse.Namespace) -> int:
    workspace = resolve_workspace(Path.cwd())
    if args.evidence_case_hmac_key_file and not args.evidence_case:
        raise DelegationError(
            "invalid_review_arguments",
            "--evidence-case-hmac-key-file requires --evidence-case",
        )
    completion_case_evidence = None
    if args.evidence_case:
        case_key = (
            load_hmac_key(args.evidence_case_hmac_key_file)
            if args.evidence_case_hmac_key_file
            else None
        )
        completion_case_evidence = evidence_case_review_summary(
            args.evidence_case,
            workspace=workspace,
            hmac_key=case_key,
        )
    if args.goal_id:
        if args.title or args.criterion or args.constraint or args.worker != "auto":
            raise DelegationError(
                "invalid_review_arguments",
                "--goal-id cannot be combined with new-goal metadata",
            )
        goal = load_goal(workspace, args.goal_id, state_root=args.state_dir)
    else:
        objective = args.goal if args.goal is not None else read_goal_file(args.goal_file)
        goal = create_goal(
            workspace,
            objective=objective,
            criteria=args.criterion,
            constraints=args.constraint,
            title=args.title,
            worker_agent=args.worker,
            state_root=args.state_dir,
        )
    try:
        receipt = review_goal(
            workspace,
            goal,
            reviewer=args.reviewer,
            model=args.model,
            timeout_seconds=args.timeout,
            max_budget_usd=args.max_budget_usd,
            state_root=args.state_dir,
            completion_case_evidence=completion_case_evidence,
        )
    except DelegationError as exc:
        raise DelegationError(
            exc.code,
            f"{exc}; delegation goal remains pending as {goal['goal_id']}",
        ) from exc
    if args.format == "json":
        print(json.dumps(receipt, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_review_text(goal, receipt), end="")
    return EXIT_OK if receipt["verdict"] == "pass" else EXIT_FINDINGS


def _inbox(args: argparse.Namespace) -> int:
    result = delegation_inbox(Path.cwd(), state_root=args.state_dir)
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_inbox_text(result), end="")
    return EXIT_OK


def _audit_session(args: argparse.Namespace) -> int:
    if args.current and args.source:
        raise ValueError("provide session paths or --current, not both")
    sources = list(args.source)
    agent = args.agent
    if args.current:
        if agent not in {"auto", "codex"}:
            raise ValueError("--current supports only the Codex session parser")
        candidate = current_codex_session()
        sources = [candidate.path]
        if agent == "auto":
            agent = "codex"
    if not sources:
        raise ValueError("provide at least one session path or --current")
    audit = audit_sessions(
        args.workspace,
        sources,
        agent=agent,
        extractor=args.extractor,
        reviewer=args.reviewer,
        extractor_model=args.extractor_model,
        reviewer_model=args.reviewer_model,
        timeout_seconds=args.timeout,
        max_budget_usd=args.max_budget_usd,
        state_root=args.state_dir,
    )
    if args.format == "json":
        print(json.dumps(audit, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_session_audit_text(audit), end="")
    return EXIT_OK if audit["verdict"] == "pass" else EXIT_FINDINGS


def _verify_current(args: argparse.Namespace) -> int:
    result = verify_current_workspace(
        args.workspace,
        sources=args.source,
        agent=args.agent,
        extractor=args.extractor,
        reviewer=args.reviewer,
        extractor_model=args.extractor_model,
        reviewer_model=args.reviewer_model,
        timeout_seconds=args.timeout,
        max_budget_usd=args.max_budget_usd,
        state_root=args.state_dir,
        max_scan=args.max_scan,
        exclude_last_user_message=bool(args.exclude_last_user_message),
    )
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_verify_current_text(result), end="")
    audit = result["audit"]
    return EXIT_OK if audit["verdict"] == "pass" else EXIT_FINDINGS


def _dashboard(args: argparse.Namespace) -> int:
    result = build_dashboard(
        args.workspace or ["."],
        state_root=args.state_dir,
        show_paths=bool(args.show_paths),
    )
    renderers = {
        "text": render_dashboard_text,
        "json": lambda value: json.dumps(
            value,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        "html": render_dashboard_html,
    }
    output = renderers[args.format](result)
    if args.output:
        path = write_output(args.output, output)
        print(f"Dashboard written: {path}")
    else:
        print(output, end="")
    counts = result["counts"]
    open_work = counts["failed"] or counts["needs_review"] or counts["pending"]
    return EXIT_FINDINGS if args.fail_on_open and open_work else EXIT_OK


def _ontology(args: argparse.Namespace) -> int:
    if args.ontology_action == "build":
        result = build_forensics_ontology(
            args.workspace or ["."],
            state_root=args.state_dir,
            audit_paths=args.audit,
            include_content=bool(args.include_content),
            show_paths=bool(args.show_paths),
        )
        graph_json = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.output:
            path = write_output(args.output, graph_json)
            print(f"Ontology graph written: {path}")
        elif args.format == "json":
            print(graph_json, end="")
        else:
            print(render_ontology_text(result), end="")
        return EXIT_OK
    graph = load_forensics_ontology(args.graph)
    result = query_forensics_ontology(
        graph,
        node_types=args.node_type,
        statuses=args.status,
        predicates=args.predicate,
        related_to=args.related_to,
        open_requirements=bool(args.open_requirements),
        stale_only=bool(args.stale_only),
        since=args.since,
        reverification_plan=bool(args.reverification_plan),
    )
    output = (
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_ontology_query_text(result)
    )
    if args.output:
        path = write_output(args.output, output)
        print(f"Ontology query written: {path}")
    else:
        print(output, end="")
    return EXIT_OK


def _parse_case_artifacts(values: Sequence[str]) -> tuple[tuple[str, str], ...]:
    artifacts: list[tuple[str, str]] = []
    for value in values:
        role, separator, path = value.partition("=")
        if not separator or not role or not path:
            raise ValueError("case artifacts must use ROLE=PATH")
        artifacts.append((role, path))
    return tuple(artifacts)


def _case(args: argparse.Namespace) -> int:
    key = load_hmac_key(args.hmac_key_file) if args.hmac_key_file else None
    if args.case_action == "build":
        result = build_evidence_case(
            args.workspace,
            args.output,
            state_root=args.state_dir,
            artifacts=_parse_case_artifacts(args.artifact),
            hmac_key=key,
        )
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(f"Completion evidence case written: {Path(args.output).expanduser()}")
            print(render_case_text(result), end="")
        return EXIT_OK
    result = verify_evidence_case(
        args.case,
        workspace=args.workspace,
        hmac_key=key,
    )
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_case_verification_text(result), end="")
    return EXIT_OK if result["verified"] else EXIT_INTEGRITY


def _proof(args: argparse.Namespace) -> int:
    if args.proof_action == "receipt-verify":
        receipt = load_proof_receipt(args.receipt)
        plan = None
        if args.plan:
            if not args.workspace:
                raise ValueError("--plan receipt verification also requires --workspace")
            plan = load_proof_plan(args.plan, workspace=args.workspace)
        result = verify_proof_receipt(
            receipt,
            plan=plan,
            workspace=args.workspace,
        )
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(render_proof_verification_text(result), end="")
        return EXIT_OK if result["verified"] else EXIT_INTEGRITY
    workspace = resolve_workspace(args.workspace)
    if args.proof_action == "init":
        if args.audit:
            audit = load_session_audit(args.audit, workspace=workspace)
        else:
            audits = discover_session_audits(
                workspace,
                state_root=args.state_dir,
            )
            if not audits:
                raise ValueError(
                    "no session audit was found; run sessionsleuth verify-current first"
                )
            audit = audits[-1]
        plan = build_proof_plan_from_audit(
            audit,
            workspace=workspace,
            proof_specs=args.proof,
        )
        path = write_output(
            args.output,
            json.dumps(plan, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        if args.format == "json":
            print(json.dumps(plan, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(f"Requirement proof plan written: {path}")
            print(render_proof_plan_text(plan), end="")
        return EXIT_OK
    plan = load_proof_plan(args.plan, workspace=workspace)
    source_audit = None
    source = plan.get("source_audit")
    if source is not None:
        if args.audit:
            source_audit = load_session_audit(args.audit, workspace=workspace)
        else:
            audits = discover_session_audits(workspace, state_root=args.state_dir)
            source_audit = next(
                (
                    item
                    for item in reversed(audits)
                    if item.get("audit_id") == source.get("audit_id")
                    and item.get("audit_sha256") == source.get("audit_sha256")
                ),
                None,
            )
            if source_audit is None:
                raise ValueError(
                    "the plan's source audit was not found; provide --audit explicitly"
                )
    if args.output:
        receipt_output = Path(args.output).expanduser().resolve(strict=False)
        try:
            receipt_output.relative_to(workspace)
        except ValueError:
            pass
        else:
            raise ValueError(
                "proof receipt output must be outside the verified workspace"
            )
    receipt = verify_proof_plan(
        plan,
        workspace=workspace,
        run_trusted_policy_checks=bool(args.run_trusted_policy_checks),
        timeout_seconds=args.timeout,
        source_audit=source_audit,
    )
    output = (
        json.dumps(receipt, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_proof_receipt_text(receipt)
    )
    if args.output:
        path = write_output(args.output, output)
        print(f"Requirement proof receipt written: {path}")
    else:
        print(output, end="")
    return EXIT_OK if receipt["verdict"] == "pass" else EXIT_FINDINGS


def _permission_evidence(args: argparse.Namespace) -> int:
    if args.permission_action != "verify":
        raise ValueError("unsupported permission evidence action")
    receipt = verify_permission_regression(
        args.case,
        args.policy,
        args.simulation,
        workspace=args.workspace,
    )
    output = json.dumps(receipt, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    path = write_output(args.output, output)
    if args.format == "json":
        print(output, end="")
    else:
        print(f"Permission evidence written: {path}")
        print(render_permission_evidence_text(receipt), end="")
    return EXIT_OK if receipt["status"] == "verified" else EXIT_INTEGRITY


def _calibrate(args: argparse.Namespace) -> int:
    if args.calibration_action == "template":
        result = calibration_template(
            args.audit,
            output_path=args.output,
            suite_id=args.suite_id,
        )
        output = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        path = write_output(args.output, output)
        print(f"Calibration template written: {path}")
        print("Review every generated label and remove *_review_required fields before scoring.")
        return EXIT_OK
    result = score_calibration_suite(args.suite)
    output = (
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_calibration_text(result)
    )
    if args.output:
        path = write_output(args.output, output)
        print(f"Calibration report written: {path}")
    else:
        print(output, end="")
    return EXIT_OK if result["qualified"] else EXIT_FINDINGS


def _policy(args: argparse.Namespace) -> int:
    if args.action == "replay":
        if not args.baseline or not args.candidate:
            raise ValueError(
                "policy replay requires --baseline and --candidate"
            )
        baseline = load_policy_file(args.baseline)
        candidate = load_policy_file(args.candidate)
        ledger_paths = tuple(args.ledger or ())
        if not ledger_paths:
            workspace = resolve_workspace(Path.cwd())
            ledger_paths = discover_evidence_ledgers(
                workspace,
                root=args.state_dir,
            )
        if not ledger_paths:
            raise ValueError("no completion-gate ledgers were found for policy replay")
        replay = replay_gate_policy(baseline, candidate, ledger_paths)
        if args.format == "json":
            print(json.dumps(replay, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(render_policy_replay_text(replay), end="")
        summary = replay["summary"]
        changed = summary["changed_decision_count"]
        indeterminate = summary["indeterminate_decision_count"]
        no_decisions = replay["status"] == "no-decisions"
        should_fail = (args.fail_on_change and changed) or (
            args.fail_on_indeterminate and (indeterminate or no_decisions)
        )
        return EXIT_FINDINGS if should_fail else EXIT_OK
    workspace = resolve_workspace(Path.cwd())
    if args.action == "audit":
        report = audit_policy_coverage(
            workspace,
            show_paths=bool(args.show_paths),
            max_files=args.max_files,
        )
        if args.format == "json":
            print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(render_policy_audit_text(report), end="")
        coverage = report["coverage"]
        fallback_count = coverage["generic_fallback"]
        return EXIT_FINDINGS if args.fail_on_fallback and fallback_count else EXIT_OK
    result: dict[str, object]
    if args.action == "init":
        if args.session_audit == "off" and (
            args.session_reviewer != "auto" or args.session_max_retries != 2
        ):
            raise ValueError("session reviewer and retries require --session-audit")
        path, policy, changed = write_suggested_policy(
            workspace,
            mode=args.mode,
            session_audit_mode=args.session_audit,
            session_audit_reviewer=args.session_reviewer,
            session_audit_max_retries=args.session_max_retries,
            dry_run=bool(args.dry_run),
        )
        if (
            args.session_audit != "off"
            and (
                policy.session_audit.mode != args.session_audit
                or policy.session_audit.reviewer != args.session_reviewer
                or policy.session_audit.max_retries != args.session_max_retries
            )
        ):
            raise ValueError(
                "the existing policy has different session_audit settings; "
                "review and update .sessionsleuth/policy.json explicitly"
            )
        result = {
            "schema": "sessionsleuth.policy-operation.v1",
            "action": "init-dry-run" if args.dry_run else "init",
            "path": str(path),
            "changed": changed,
            "policy": policy_document(policy),
            "sha256": policy.sha256,
        }
    else:
        policy = load_policy(workspace)
        result = {
            "schema": "sessionsleuth.policy-operation.v1",
            "action": args.action,
            "path": str(policy.path) if policy.path else None,
            "source": policy.source,
            "policy": policy_document(policy),
            "sha256": policy.sha256,
        }
    if args.format == "json" or args.action == "show":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    elif args.action == "validate":
        print(f"VALID: {result['path'] or 'built-in advisory default'}")
        print(f"Policy SHA-256: {result['sha256']}")
    else:
        state = "created" if result.get("changed") else "existing"
        print(f"POLICY: {state}: {result['path']}")
    return EXIT_OK


def _ci(args: argparse.Namespace) -> int:
    workspace = resolve_workspace(Path.cwd())
    if args.ci_action == "trust-init":
        key = load_hmac_key(args.hmac_key_file) if args.hmac_key_file else None
        if args.kind == "hmac-sha256" and key is None:
            raise ValueError("--hmac-key-file is required for an HMAC trust issuer")
        if args.kind == "github-attestation" and key is not None:
            raise ValueError("GitHub attestation trust does not use --hmac-key-file")
        provider = args.provider or (
            "github-actions" if args.kind == "github-attestation" else "generic"
        )
        issuer = make_ci_trust_issuer(
            issuer_id=args.issuer,
            kind=args.kind,
            provider=provider,
            repository=args.repository,
            check_ids=tuple(args.check_id),
            max_age_seconds=args.max_age_seconds,
            key_id=hmac_key_id(key) if key is not None else None,
            signer_workflow=args.signer_workflow,
            source_ref=args.source_ref,
            require_protected_ref=bool(args.require_protected_ref),
            deny_self_hosted_runners=(
                not args.allow_self_hosted_runners
                if args.kind == "github-attestation"
                else False
            ),
        )
        path, trust_policy, changed = write_ci_trust(
            workspace,
            issuer,
            dry_run=bool(args.dry_run),
        )
        result: dict[str, object] = {
            "schema": "sessionsleuth.ci-trust-operation.v1",
            "action": "trust-init-dry-run" if args.dry_run else "trust-init",
            "path": str(path),
            "changed": changed,
            "trust": trust_policy_document(trust_policy),
            "sha256": trust_policy.sha256,
        }
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            state = "created" if changed else "existing"
            print(f"CI TRUST: {state}: {path}")
            print(f"Trust SHA-256: {trust_policy.sha256}")
        return EXIT_OK
    if args.ci_action == "emit":
        key = load_hmac_key(args.hmac_key_file) if args.hmac_key_file else None
        evidence = create_ci_evidence(
            workspace,
            checks=parse_check_specs(tuple(args.check)),
            provider=args.provider,
            repository=args.repository,
            commit_sha=args.commit,
            run_id=args.run_id,
            run_attempt=args.run_attempt,
            ref=args.ref,
            key=key,
        )
        output = write_output(
            args.output,
            json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        result = {
            "schema": "sessionsleuth.ci-operation.v1",
            "action": "emit",
            "output": str(output),
            "provider": evidence["provider"],
            "commit_sha": evidence["commit_sha"],
            "policy_sha256": evidence["policy_sha256"],
            "check_ids": [item["id"] for item in evidence["checks"]],
            "integrity": evidence["integrity"]["algorithm"],
        }
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(f"CI EVIDENCE: written: {output}")
            print(f"Commit: {evidence['commit_sha']}")
            print(f"Integrity: {evidence['integrity']['algorithm']}")
        return EXIT_OK
    if args.ci_action == "verify":
        key = load_hmac_key(args.hmac_key_file) if args.hmac_key_file else None
        trust = load_ci_trust(workspace)
        receipt, path = verify_and_store_ci_evidence(
            workspace,
            args.evidence,
            trust=trust,
            issuer_id=args.issuer,
            key=key,
            bundle=args.bundle,
            state_root=args.state_dir,
        )
        result = {
            "schema": "sessionsleuth.ci-operation.v1",
            "action": "verify",
            "receipt_path": str(path),
            "receipt": receipt,
        }
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(f"CI EVIDENCE: VERIFIED ({receipt['verification_kind']})")
            print(f"Checks: {', '.join(receipt['successful_check_ids'])}")
            print(f"Receipt SHA-256: {receipt['receipt_sha256']}")
        return EXIT_OK
    gate_policy = load_policy(workspace)
    trust = load_ci_trust(workspace)
    result = ci_status_document(
        workspace,
        policy=gate_policy,
        trust=trust,
        commit_sha=git_head(workspace),
        state_root=args.state_dir,
    )
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_ci_status_text(result), end="")
    return EXIT_OK


def _hook(args: argparse.Namespace) -> int:
    if args.integration != HOOK_INTEGRATION_ID:
        raise ValueError("unsupported SessionSleuth hook integration id")
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    raw = stream.read(MAX_HOOK_INPUT_BYTES + 1)
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if len(raw) > MAX_HOOK_INPUT_BYTES:
        raise ValueError("hook input exceeds the bounded size")
    try:
        payload = loads_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, StrictJsonError) as exc:
        raise ValueError("hook input is not strict UTF-8 JSON") from exc
    if not isinstance(payload, Mapping):
        raise ValueError("hook input must be a JSON object")
    output = handle_hook(payload, agent=args.agent, state_root=args.state_dir)
    if output is not None:
        print(json.dumps(output, ensure_ascii=False, separators=(",", ":")))
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    handlers = {
        "demo": _demo,
        "init": _init,
        "inspect": _inspect,
        "doctor": _doctor,
        "compatibility": _compatibility,
        "compare": _compare,
        "verify": _verify,
        "rules": _rules,
        "schema": _schema,
        "setup": _setup,
        "uninstall": _uninstall,
        "status": _status,
        "review": _review,
        "audit-session": _audit_session,
        "verify-current": _verify_current,
        "inbox": _inbox,
        "dashboard": _dashboard,
        "ontology": _ontology,
        "case": _case,
        "proof": _proof,
        "permission-evidence": _permission_evidence,
        "calibrate": _calibrate,
        "policy": _policy,
        "ci": _ci,
        "hook": _hook,
    }
    try:
        return handlers[args.command](args)
    except (OSError, ValueError) as exc:
        code = getattr(exc, "code", type(exc).__name__)
        print(f"sessionsleuth: {code}: {exc}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    raise SystemExit(main())
