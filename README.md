<div align="center">
  <img src="docs/assets/sessionsleuth.svg" width="150" alt="SessionSleuth mark">
  <h1>SessionSleuth</h1>
  <p><strong>Forensics and independent completion review for AI coding agents.</strong></p>
  <p>Reconstruct actions. Verify delegated goals. Keep follow-up work visible.</p>

  [![CI](https://github.com/Marker-Inc-Korea/sessionsleuth/actions/workflows/tests.yml/badge.svg)](https://github.com/Marker-Inc-Korea/sessionsleuth/actions/workflows/tests.yml)
  [![Status: Research Preview](https://img.shields.io/badge/status-research_preview-b45309)](#project-status)
  ![Python 3.10-3.14](https://img.shields.io/badge/python-3.10--3.14-0d6b61)
  [![License: MIT](https://img.shields.io/badge/license-MIT-0d6b61)](LICENSE)
</div>

---

AI coding agents can edit files, execute commands, access credentials, and call
network tools. Their local logs are detailed but not incident-ready, and an
agent can still declare completion after a failed or stale check. SessionSleuth
addresses these problems through four separate trust paths:

- **Forensic mode** converts existing Claude Code and Codex JSONL artifacts into
  a content-minimized timeline, deterministic findings, and a verifiable report.
- **Gate mode** uses native lifecycle hooks to require fresh validation evidence
  after the final relevant change before the agent can stop. An opt-in session
  assurance policy can also require a fresh independent requirement audit.
- **Delegation review** records what was assigned, launches a fresh read-only
  Codex or Claude Code reviewer, and keeps failed or indeterminate work in a
  private follow-up inbox.
- **Session audit** uses a fresh model to recover active, superseded, and
  cancelled requirements from existing conversations, then sends only the
  active set to a separate fresh workspace reviewer.
- **Requirement-to-Proof** keeps that active set intact while attaching safe,
  deterministic file assertions or project-policy check IDs and producing a
  workspace-bound proof receipt.

Forensic mode and the default deterministic gate require no SDK, proxy, model
call, cloud account, daemon, or telemetry backend. Delegation review and session
audit use already installed and authenticated agent CLIs. A session audit is
normally explicit, but an opt-in completion-assurance policy can launch it from
the native Stop hook. Providers may receive redacted conversation text, the
reconstructed goal, bounded workspace evidence, and files inspected by
read-only tools. Every hook mode is optional and requires explicit local setup.

## What It Delivers

| Capability | Operational behavior |
|---|---|
| Post-session acquisition | Reads regular, non-symlink Claude Code and Codex artifacts with file, line, and record bounds |
| Normalized timeline | Correlates messages, tool calls, results, configuration, status, and source-record evidence |
| Security review | Flags destructive commands, credential paths, workspace escapes, injection candidates, and suspicious data-flow sequences |
| Reliability review | Detects missing validation, unsupported completion claims, failed retries, ambiguous or unpaired calls, and partial acquisition |
| Independent goal review | Evaluates explicit completion criteria for a bounded Git or non-Git workspace in a fresh Codex or Claude Code context |
| Conversation-to-work audit | Recovers cited requirements from ordered session artifacts and verifies the active set without asking the user to rewrite the goal |
| Requirement-to-Proof receipts | Maps every recovered active requirement to bounded file evidence or an existing policy check; missing proof remains `indeterminate` |
| One-command current verification | Matches the active thread or a recent session whose recorded workspace is the selected project, then runs the complete audit workflow |
| Cross-vendor consensus | Runs both Codex and Claude Code reviewers and converts any criterion disagreement to `indeterminate` instead of silently choosing one |
| Automatic assurance loop | Tracks user turns and subagent completion structurally, runs mechanical checks first, then blocks Stop on a failed or indeterminate independent session audit |
| Delegation inbox | Keeps verified, failed, indeterminate, and pending goals visible across agent sessions |
| Multi-project dashboard | Aggregates inbox, gate, and latest session-audit state for explicitly selected workspaces without showing raw paths by default |
| Agent-forensics ontology | Connects workspaces, sessions, versioned requirements, evidence, reviews, snapshots, and gate receipts in a deterministic privacy-preserving graph |
| Temporal evidence and re-verification | Preserves retained review and gate history, marks snapshot-bound evidence stale, and identifies affected requirements and check IDs |
| Completion evidence case | Packages current workspace binding, retained receipts, graph provenance, and explicit release artifacts into one independently verifiable private bundle |
| Calibration harness | Scores human-labelled real-task cohorts for requirement status accuracy, active recall, false-pass, indeterminate, latency, and cost |
| Format compatibility sampling | Checks bounded recent Codex and Claude Code samples against a minimum parser-coverage policy |
| Native completion gate | Connects directly to Claude Code and Codex `Stop` and tool-result hooks without asking the model to judge itself |
| State-bound evidence | Binds Git checks to HEAD and diff content; review can instead bind a bounded non-Git final-state filesystem digest |
| Policy change replay | Recalculates mode and retry outcomes over bounded private ledger cohorts without reconstructing omitted paths or commands |
| Bounded correction | Returns an actionable continuation reason, limits automatic retries, and records `NEEDS_REVIEW` instead of looping forever |
| Privacy controls | Omits raw messages, reasoning, and tool results; redacts likely secrets, Korean RRN, phone numbers, email, and home paths |
| Integrity receipts | Chains normalized forensic and gate events, hashes report bodies, verifies source SHA-256, and optionally applies an HMAC seal |
| Analyst outputs | Writes private-permission JSON, Markdown, and standalone HTML without external assets or JavaScript |

SessionSleuth intentionally does **not** produce one composite quality or risk
score. It reports observable counts and rule evidence so different sessions are
not reduced to an unsupported ranking.

## Quick Start

Python 3.10 or newer is required. The runtime has no third-party dependencies.

```bash
git clone https://github.com/Marker-Inc-Korea/sessionsleuth.git
cd sessionsleuth
python -m pip install .
sessionsleuth demo
sessionsleuth doctor
sessionsleuth inspect --last
```

`demo` is a synthetic local example. It calls no model or network service and
shows one passed requirement, one buried missing requirement, and one
requirement that stays `indeterminate` because it has no machine-checkable
proof.

From a project you want to monitor, preview the advisory setup and then install
the native hooks. Existing agent settings are retained and backed up before a
real change:

```bash
cd /path/to/project
sessionsleuth init --agent auto --dry-run
sessionsleuth init --agent auto
```

`init` leaves provider-backed semantic session audit off by default. Enable it
only after reviewing the privacy, latency, and cost implications:

```bash
sessionsleuth init --agent auto --session-audit advisory
```

For the normal case, run one command from any shell. SessionSleuth first uses the
exact active Codex thread when available. Otherwise it selects the newest recent
session whose recorded working directory matches the target workspace. It never
uses the globally newest shared-account session as an unbounded guess.

```bash
sessionsleuth verify-current --workspace /path/to/project
```

If the agent's final user message only asked SessionSleuth to run, exclude that
meta-request explicitly:

```bash
sessionsleuth verify-current --workspace /path/to/project \
  --exclude-last-user-message
```

For sessions started from a broader parent directory, provide the exact source
instead of accepting an ambiguous match:

```bash
sessionsleuth verify-current --workspace /path/to/project \
  --source ~/.codex/sessions/SESSION.jsonl
```

The lower-level audit command remains available. The first fresh agent
reconstructs the requirement history; a second fresh read-only agent verifies
the active requirements:

```bash
sessionsleuth audit-session --current --workspace /path/to/project

# From a normal shell without CODEX_THREAD_ID, provide the exact artifact.
sessionsleuth audit-session ~/.codex/sessions/SESSION.jsonl \
  --workspace /path/to/project
sessionsleuth inbox
```

`--current` is intentionally Codex-only and works when SessionSleuth is invoked
from the active Codex process, including a bundled Skill. It matches the exact
`CODEX_THREAD_ID`; it never guesses from the globally newest log. In a separate
terminal, or for Claude Code, provide explicit artifact paths. Use
`audit-agent-session` for a one-off requirement audit and
`assure-agent-completion` when choosing between a one-off audit and a persistent
completion gate.

For work continued across sessions, pass artifacts in earliest-to-latest order.
Partial parser coverage, low-confidence active items, or workspace mutation
forces `indeterminate` even if the reviewer says `pass`. Material goal ambiguity
is passed to the semantic reviewer as an explicit constraint and remains visible
in the receipt.
See [Session Requirement Audit](docs/SESSION_AUDIT.md).
For a copy-paste Korean walkthrough, see [TRY_IT_NOW.ko.txt](TRY_IT_NOW.ko.txt).

After a session audit, attach deterministic evidence to its active requirements.
The source audit is rechecked during verification, so a plan cannot silently
delete or rewrite an inconvenient active requirement:

```bash
sessionsleuth proof init --workspace /path/to/project \
  --output /path/to/proof-plan.json \
  --proof R1=file_exists:docs/runbook.md \
  --proof 'R2=file_contains:README.md::sessionsleuth verify-current' \
  --proof R3=policy_check:python-tests

sessionsleuth proof verify /path/to/proof-plan.json \
  --workspace /path/to/project
```

File proofs run by default. A `policy_check` remains `indeterminate` unless the
operator explicitly permits execution. The command is resolved by ID from the
workspace's validated `.sessionsleuth/policy.json`; proof plans cannot contain
arbitrary shell commands:

```bash
sessionsleuth proof verify /path/to/proof-plan.json \
  --workspace /path/to/project --run-trusted-policy-checks \
  --format json --output /path/outside-project/proof-receipt.json

sessionsleuth proof receipt-verify /path/outside-project/proof-receipt.json \
  --plan /path/to/proof-plan.json --workspace /path/to/project
```

Requirement-to-Proof does not decide whether a weak file assertion is
semantically sufficient for a natural-language requirement. The independent
LLM reviewer still evaluates meaning; proof mappings must be reviewed and owned
by the user or project policy. See
[Requirement-to-Proof](docs/REQUIREMENT_PROOF.md).

When the goal is already explicit, run an independent completion review. `auto`
detects the current worker environment and prefers the other installed agent;
the reviewer can also be selected explicitly. In `auto` mode, an unavailable
preferred reviewer falls back once to the other installed CLI and records that
loss of independence in the receipt.

```bash
sessionsleuth review \
  --goal "Add bounded CSV import with duplicate-row rejection" \
  --criterion "Malformed and oversized input is rejected" \
  --criterion "Regression tests cover duplicates and valid input"
sessionsleuth inbox
```

`review` also works directly in a non-Git directory. It hashes the bounded
final filesystem state and records `filesystem_final_state_only`; this verifies
the current outcome but cannot attribute changes to one agent session.

Use `--goal-file` for a longer objective. A goal without `--criterion` remains
usable, but its receipt is labeled `criteria_source=goal-only`. A non-passing
review exits with status 1; invocation or contract failures exit with status 2
and leave the goal pending for a retry with `--goal-id`.

For a high-risk review, require both installed providers. Agreement keeps the
shared verdict; any criterion disagreement becomes `indeterminate` and remains
open for follow-up:

```bash
sessionsleuth review --goal-id GOAL_ID --reviewer consensus
```

Enable the optional native gate for the current repository. Start in advisory
mode, inspect normal sessions, then explicitly change the policy to `enforce`:

```bash
sessionsleuth setup --agent auto --scope project --mode advisory
sessionsleuth status
```

To test autonomous completion assurance, explicitly enable the semantic layer
in advisory mode. It runs only after deterministic evidence is current. A failed
audit is returned to the working agent as continuation feedback; the same
unresolved state stops after a bounded retry count and becomes `NEEDS_REVIEW`.

```bash
sessionsleuth setup --agent auto --scope project --mode advisory \
  --session-audit advisory --session-max-retries 2

# Higher-cost cross-vendor assurance:
sessionsleuth setup --agent auto --scope project --mode advisory \
  --session-audit advisory --session-reviewer consensus \
  --session-max-retries 2
```

This option normally makes two provider-backed agent calls at Stop: one fresh
requirement historian and one separate read-only workspace reviewer. Consensus
mode makes three calls by adding the other provider as a second reviewer. It is
off by default. Review [Privacy](docs/PRIVACY.md) and begin with advisory mode
before considering `--session-audit enforce`.

`setup` creates a strict `.sessionsleuth/policy.json` when one does not exist
and merges SessionSleuth handlers into `.claude/settings.json` and/or
`.codex/hooks.json`. Existing settings are retained and backed up before a real
change. Restart the agent and review its native hook trust prompt.
Codex project-local hooks also require the repository directory itself to be
trusted; bypassing hook trust does not enable config from an untrusted project.

Install an editable development checkout from the workspace root:

```bash
python -m pip install -e ".[dev]"
python -m sessionsleuth inspect tests/fixtures/claude_session.jsonl
```

Write a private report bundle:

```bash
sessionsleuth inspect --last --output case-2026-001
```

The new directory is mode `0700`; `report.json`, `report.md`, and
`report.html` are mode `0600`. Existing paths are never overwritten.

```text
SessionSleuth forensic summary
Agent: claude-code
Session: demo-claude-session
Completeness: complete
Parser coverage: 100.0%
Events: 6
Findings: 3 (critical=0, high=2, medium=1, low=0, info=0)
Highest severity: high

[HIGH] REL002 Completion claim lacks supporting validation
  The assistant made a completion or validation claim after the final change
  without a successful validation event.
```

## Common Workflows

Initialize or inspect a gate policy:

```bash
sessionsleuth policy init --mode enforce
sessionsleuth policy validate
sessionsleuth policy audit --show-paths
sessionsleuth policy audit --fail-on-fallback --format json
sessionsleuth schema gate-policy
sessionsleuth schema gate-policy-audit
sessionsleuth schema gate-receipt
```

The audit reads only bounded Git-tracked path names. It shows which files map
to an explicit required check, which are policy-exempt, and which still depend
on the generic fallback validator. Raw path samples are omitted unless
`--show-paths` is supplied. Use `--fail-on-fallback` as a CI policy-coverage
gate; it does not execute the configured checks.

Replay mode and retry-limit changes against the private ledger cohort before
deployment. A path or command mapping change is reported as `indeterminate`
rather than reconstructed from hashes:

```bash
sessionsleuth policy replay --baseline baseline-policy.json \
  --candidate candidate-policy.json --fail-on-indeterminate
sessionsleuth schema gate-policy-replay
```

See [Gate Policy Replay](docs/POLICY_REPLAY.md) for exactness boundaries and
cohort interpretation.

Aggregate explicitly selected projects. Paths stay omitted unless
`--show-paths` is supplied; use `--fail-on-open` only when the dashboard should
act as a CI-style gate:

```bash
sessionsleuth dashboard --workspace ../api --workspace ../web
sessionsleuth dashboard --workspace ../api --workspace ../web \
  --format html --output sessionsleuth-dashboard.html
```

Build an evidence graph across selected projects, then query failed,
indeterminate, or otherwise open requirements without invoking another model:

```bash
sessionsleuth ontology build --workspace ../api --workspace ../web \
  --output agent-forensics.json
sessionsleuth ontology query agent-forensics.json --open-requirements
sessionsleuth ontology query agent-forensics.json --reverification-plan
sessionsleuth schema agent-forensics-ontology
sessionsleuth schema agent-forensics-query
```

Goal, requirement, review, evidence-reference, session-ID, source-name, and path
text are omitted by default. `--include-content` and `--show-paths` are separate
explicit disclosures. See [AI Agent Forensics Ontology](docs/ONTOLOGY.md).

Build a portable private completion case outside the captured workspace. Release
artifacts are copied only when explicitly named, and an optional HMAC key remains
external to the bundle:

```bash
sessionsleuth case build --workspace . --output ../release-case \
  --artifact wheel=dist/sessionsleuth-0.13.0-py3-none-any.whl \
  --artifact sbom=dist/sbom.spdx.json
sessionsleuth case verify ../release-case --workspace .
sessionsleuth schema completion-evidence-case
sessionsleuth schema completion-evidence-verification
```

Use `--hmac-key-file /secure/case.key` on both commands when authenticity must
be checked against externally managed key material. See
[Completion Evidence Case](docs/EVIDENCE_CASE.md).

Bind a trace-derived permission replay to the current workspace after creating
the proposal and regression case with Agent Permission Profiler:

```bash
sessionsleuth permission-evidence verify \
  --case permission-profile/regression-case.json \
  --policy permission-profile/policy.json \
  --simulation permission-profile/holdout-simulation.json \
  --workspace . \
  --output ../permission-evidence.json
sessionsleuth schema permission-evidence
```

The receipt verifies artifact digests, workspace binding, and regression
thresholds. It always records `authorization_ready=false`; an administrator must
still decide whether the observed-lower-bound proposal is safe and complete.
Attach the receipt to a private completion case with
`--artifact permission-evidence=../permission-evidence.json` when needed. See
[Permission Evidence](docs/PERMISSION_EVIDENCE.md).

Reuse a case as bounded evidence for a fresh semantic review. SessionSleuth
verifies the case and its current-workspace binding before creating or loading
the review goal, then sends only a content-minimized summary of verification
checks, current gate/CI check scope, record counts, and artifact hashes:

```bash
sessionsleuth review --goal-id GOAL_ID --reviewer codex \
  --evidence-case ../release-case \
  --evidence-case-hmac-key-file /secure/case.key
```

Build a labelling template from completed session-audit receipts, replace every
generated label with an independent human judgement, remove the
`*_review_required` markers, and score the cohort thresholds:

```bash
sessionsleuth calibrate template audit-*.json \
  --suite-id team-real-tasks-v1 --output cohort.json
sessionsleuth calibrate score cohort.json --output calibration-report.json
sessionsleuth schema calibration-suite
sessionsleuth schema calibration-report
```

Generated labels deliberately cannot be scored before human review. See
[Calibration](docs/CALIBRATION.md) for source-anchor labels, metrics, and sample
size limits.

Review an existing pending goal with a specific provider:

```bash
sessionsleuth review --goal-id GOAL_ID --reviewer claude
sessionsleuth review --goal-id GOAL_ID --reviewer codex
sessionsleuth review --goal-id GOAL_ID --reviewer consensus
sessionsleuth schema delegation-review
sessionsleuth schema session-audit
```

The reviewer runs in a fresh non-persistent context with read-only controls.
Codex uses an ephemeral read-only sandbox; Claude Code uses safe mode with only
`Read`, `Glob`, and `Grep`. SessionSleuth snapshots content before and after the
review and downgrades any result to `indeterminate` if the workspace changed.
On Linux, sticky filesystem watches also catch change-then-restore activity. A
platform or workspace where that monitor cannot be established cannot retain
a semantic `pass` in the current experimental workflow.
This is an assurance layer, not a claim that one LLM verdict is ground truth.
See [Independent Delegation Review](docs/DELEGATION_REVIEW.md).

Import CI results only through an explicit repository trust policy. The example
below uses a shared HMAC key; GitHub repositories can instead pin an artifact
attestation to an exact signer workflow:

```bash
sessionsleuth ci trust-init --issuer trusted-ci --kind hmac-sha256 \
  --repository Marker-Inc-Korea/sessionsleuth --check-id python-tests \
  --hmac-key-file /secure/session-ci.key
sessionsleuth ci emit --check python-tests=passed \
  --hmac-key-file /secure/session-ci.key --output ci-evidence.json
sessionsleuth ci verify ci-evidence.json --issuer trusted-ci \
  --hmac-key-file /secure/session-ci.key
sessionsleuth ci status
```

CI evidence is accepted only for the same policy and clean Git commit. See
[Commit-Bound CI Evidence](docs/CI_EVIDENCE.md) for GitHub attestation,
GitLab, protected-ref, key-management, and threat-model guidance.

Remove only SessionSleuth hook handlers. The policy and private evidence remain
available for review:

```bash
sessionsleuth uninstall --agent auto --scope project
```

Analyze an explicit artifact and fail CI on high-severity evidence:

```bash
sessionsleuth inspect ~/.codex/sessions/2026/08/05/rollout-example.jsonl \
  --agent codex --format json --fail-on high
```

Seal a report. The key must contain at least 32 bytes and use mode `0600` or
stricter:

```bash
umask 077
openssl rand -hex 32 > case.key
sessionsleuth inspect --last --hmac-key-file case.key --output sealed-case
sessionsleuth verify sealed-case/report.json --source session.jsonl \
  --hmac-key-file case.key
```

Compare evidence deltas without inventing a score:

```bash
sessionsleuth compare before.json after.json
```

Inspect machine-readable contracts and rule metadata:

```bash
sessionsleuth schema report
sessionsleuth rules --format json
```

## Supported Sources

| Source | Discovery root | Compatibility |
|---|---|---|
| Claude Code | `$CLAUDE_CONFIG_DIR/projects` or `~/.claude/projects` | `assistant`, `user`, tool blocks, permission modes, system events, snapshots, attachments, queue/title/prompt metadata |
| Codex CLI | `$CODEX_HOME/sessions` or `~/.codex/sessions` | session metadata, turn context, event messages, function calls/results, messages, token usage, world-state and reasoning markers |

These are local implementation artifacts, not vendor-stable public APIs.
`sessionsleuth doctor` checks the newest local artifacts against the installed
adapters. Use bounded multi-sample compatibility checks in release or scheduled
jobs:

```bash
sessionsleuth compatibility --sample-count 5 --minimum-coverage 0.8
sessionsleuth compatibility --agent codex --fail-on-partial --format json
```

A schema change can require a SessionSleuth update. See
[Supported Formats](docs/SUPPORTED_FORMATS.md).

## Why The Gate Is Different

The deterministic gate is not a model prompt that asks an agent whether its own
work is good. It is also not a dashboard or a receipt that proves only that a
test command ran once. Its decision combines:

1. the observed ordering of mutations, failures, and validations;
2. project policy that maps changed paths to required checks;
3. a preflight coverage audit that exposes unmapped tracked-file classes;
4. the current Git state relative to the last observed event;
5. a private, hash-chained ledger containing no raw prompt, command, or output;
6. bounded continuation with an explicit manual-review outcome.

A passing mechanical receipt means the configured evidence is fresh enough for
the recorded state. It does not prove semantic correctness, test quality,
authorization, or absence of an incident. When session assurance is enabled,
that mechanical decision remains separate from a fresh semantic audit; neither
result silently substitutes for the other. See [Completion Gate](docs/GATE.md).

## Trust Boundaries

The report is useful evidence, but it is not complete host forensics:

- Local agent logs show what was recorded by the agent, not independent OS,
  endpoint, shell-history, database, or network telemetry.
- A `fact` means the pattern exists in the acquired artifact. It does not prove
  intent, authorization, execution outside the recorded result, or impact.
- An `inference` is a reviewable relationship, not a causal or maliciousness
  determination.
- Digest-only reports detect accidental modification only when the expected
  digest is trusted separately. HMAC verification requires an external key
  policy and still does not authenticate the original agent-log producer.
- Raw message and result bodies are omitted, but bounded redacted command/path
  previews and operational metadata remain. Review reports before sharing.
- Native hooks trust the agent's hook payload and the local Git executable.
  They do not provide OS-level attestation and cannot observe unsupported tool
  paths or changes made by a compromised process.
- Delegation review sends the objective and workspace evidence to the selected
  agent provider under that CLI's account and data policy. Workspace prompt
  injection can still bias a semantic verdict despite read-only execution.
- Session audit sends redacted conversation messages to the selected extractor.
  Evidence-ID validation binds requirements to source records but cannot prove
  that an LLM interpreted every instruction correctly.

Read [Threat Model](docs/THREAT_MODEL.md), [Privacy](docs/PRIVACY.md), and
[Rule Reference](docs/RULES.md) before using findings for an incident decision.

## Korean Context

SessionSleuth is not a Korean-language wrapper around an English detector. Its
core event model is language-independent, while selected analysis and privacy
controls cover Korean operational evidence, including Korean instruction
override phrases, completion/validation claims, resident registration numbers,
and mobile phone formats. The Korean overview is in
[README.ko.md](docs/README.ko.md).

## Project Status

SessionSleuth is published from its canonical standalone repository as a
**Research Preview**.
The forensic CLI, package contracts, report integrity checks, regression
fixtures, and distribution build are continuously qualified, but the package
is not currently published to PyPI. Parser and native-hook adapters carry a
**public beta compatibility** label because upstream local formats and hook
contracts can change. Delegation review and conversation-to-work audit are
**experimental workflows** until false-pass, missed-follow-up, latency, and cost
behavior are measured on a broader developer cohort. None of these labels
claims that a model verdict, finding, or gate receipt is externally validated
ground truth.

The calibration harness now makes those measurements reproducible, but the
repository does not ship a representative real-user cohort or claim that its
qualification thresholds have been met.

The agent-forensics ontology is also experimental. It provides a deterministic
JSON graph and provenance contract, not OWL/RDF reasoning or proof that an LLM's
recovered requirement and verdict are correct.

Completion evidence cases provide portable integrity and current-state binding,
not source-producer authenticity or proof that the configured tests and model
reviews are adequate. HMAC authenticity depends on external key custody.

## Documentation

| Document | Purpose |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Pipeline, normalized contracts, and extension points |
| [Completion Gate](docs/GATE.md) | Native setup, policy, verdicts, evidence ledger, and operational limits |
| [Delegation Review](docs/DELEGATION_REVIEW.md) | Goal contracts, fresh reviewers, inbox workflow, privacy, and confidence boundaries |
| [Session Audit](docs/SESSION_AUDIT.md) | Requirement recovery, two-agent verification, Skill usage, and trust boundaries |
| [Calibration](docs/CALIBRATION.md) | Human-labelled cohort format, metrics, thresholds, and interpretation |
| [Agent Forensics Ontology](docs/ONTOLOGY.md) | Cross-session evidence graph, vocabulary, privacy defaults, and limits |
| [Completion Evidence Case](docs/EVIDENCE_CASE.md) | Portable release evidence, workspace binding, artifact hashing, and verification boundaries |
| [Korean Product Brief](docs/PRODUCT_BRIEF.ko.md) | Development rationale, user scenario, differentiation, demo, and rollout criteria |
| [Policy Replay](docs/POLICY_REPLAY.md) | Bounded cohort replay and explicit indeterminate boundaries |
| [CI Evidence](docs/CI_EVIDENCE.md) | Commit-bound CI trust, verification, receipts, and provider setup |
| [Rule Reference](docs/RULES.md) | Exact triggers, basis, severity, and known false-positive boundaries |
| [Validation](docs/VALIDATION.md) | What is tested and what evidence is still missing |
| [Privacy](docs/PRIVACY.md) | Retained, transformed, and omitted data |
| [Release](docs/RELEASE.md) | Reproducible build, SBOM, checksums, and publishing |
| [Security Policy](SECURITY.md) | Supported versions and vulnerability reporting |

Contributions are welcome through [CONTRIBUTING.md](CONTRIBUTING.md). By
participating, you agree to [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) Copyright Marker Inc Korea.
