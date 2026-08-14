# Changelog

All notable changes are documented here. The project follows semantic
versioning and the structure of Keep a Changelog.

## Unreleased

## 0.13.0 - 2026-08-14

### Added

- `permission-evidence verify` for independently checking Agent Permission
  Profiler policy, regression-case, and replay artifacts against the current
  workspace.
- Digest-bound permission evidence receipts with explicit blocked,
  indeterminate, and deterministic-coverage measurements.
- A versioned `permission-evidence` JSON Schema contract and optional completion
  case artifact workflow.

### Security

- External permission artifacts are bounded, regular non-symlink JSON inputs.
- Policy and simulation digests, workspace binding, and regression thresholds
  must all agree before a receipt is marked verified.
- Every permission receipt fixes `authorization_ready=false`: successful
  regression verification is evidence integrity, not permission approval.

### Validation

- Added success, regression-failure, receipt-integrity, schema, and CLI tests.
- An actual content-minimized Codex holdout replay produced a workspace-bound
  verified receipt while preserving the non-authorization boundary.

## 0.12.0 - 2026-08-13

### Added

- `sessionsleuth demo`, a sub-second synthetic missed-requirement demonstration
  that makes no model or network call.
- `sessionsleuth init`, a concise onboarding wrapper around the existing
  idempotent, backup-preserving hook and advisory-policy setup.
- Requirement-to-Proof plans and workspace-bound receipts for safe
  `file_exists`, `file_absent`, `file_contains`, and gate-policy check evidence.
- `proof init` generation from retained or explicit session audits and
  `proof verify` evaluation with distinct pass, fail, and indeterminate outcomes.
- `proof receipt-verify` for strict receipt integrity, optional source-plan
  binding, and current-workspace freshness verification.
- Versioned proof-plan and proof-receipt JSON Schema contracts plus a four-case
  public deterministic smoke cohort.

### Security

- Audit-derived proof plans are checked against the integrity-verified source
  audit, preventing active requirements from being deleted, reordered, or
  rewritten before proof evaluation.
- Proof plans cannot contain arbitrary commands. Policy checks are resolved by
  ID from the validated project policy and execute without a shell only after
  explicit `--run-trusted-policy-checks` consent.
- File predicates reject absolute, traversing, non-normalized, symlinked,
  oversized, changing, and non-regular targets. Receipts retain hashes and
  bounded metadata rather than file or process output content.
- Every parent path component is opened descriptor-relatively with no symlink
  following, preventing checked parents from being replaced to redirect reads.
- Proof evaluation and policy execution become indeterminate if the workspace
  changes or sticky mutation observation is unavailable.
- Plan and receipt requirement/proof IDs are JSON object keys, making uniqueness
  structural; path and per-requirement proof bounds match runtime and schema.
- Receipt verification rejects malformed timestamps, nested evidence values,
  non-finite numbers, and contradictory stable-workspace claims even when an
  untrusted writer recomputes the unkeyed receipt digest.
- Stable receipts use one shared snapshot while unstable receipts retain both
  endpoints, so the public schema cannot represent unequal hashes as stable.

### Validation

- Added focused schema, CLI, path-boundary, parent-replacement race, symlink,
  unavailable-monitor, source-audit lineage, policy execution, fail-closed, and
  public-cohort regression coverage.

## 0.11.0 - 2026-08-11

### Added

- Portable completion evidence cases that bind the current bounded workspace
  snapshot, ontology graph, retained goals, reviews, session audits, complete
  gate-event chains, gate receipts, CI receipts, and explicit release artifacts.
- `case build` and `case verify` commands with canonical manifest digests,
  optional external-key HMAC seals, copied artifact hashes, no-overwrite private
  output, and optional live-workspace rebinding.
- `review --evidence-case` support that verifies current-workspace binding before
  goal creation and gives a fresh reviewer only bounded case, gate/CI check, and
  artifact metadata rather than private manifest or artifact content.
- Full retained standalone-review history, integrity-chained gate-decision
  history, CI receipt nodes, current snapshot nodes, and temporal ordering in
  the agent-forensics ontology.
- Deterministic stale-evidence queries and a bounded requirement/review/check
  re-verification plan through `ontology query --reverification-plan`.
- Re-verification plans that preserve stale history for forensics but suppress
  an older stale review or gate event after a newer event supersedes it.

### Security

- Case output must remain outside the captured workspace, artifacts are copied
  through bounded regular-file reads, and an endpoint snapshot rejects a
  workspace that changes while evidence is collected.
- Sealed cases fail verification when the external HMAC key is absent or wrong.
  Raw session JSONL is never copied; retained session-audit requirement text and
  explicitly selected release artifacts remain private content.
- Providing a key for an unsealed case fails as an anti-downgrade policy;
  verification also rejects unregistered files, artifact symlinks, and files
  that change while read.
- Invalid, stale, or wrongly sealed review cases fail before provider invocation
  and before a new delegation goal can be persisted.
- Historical review, gate, and CI documents retain their native declared digest
  checks in addition to the case-level canonical digest.

### Validation

- Added regression coverage for case schema validation, HMAC and workspace
  binding, artifact tampering, CLI operation, historical review ordering, full
  gate chains, stale propagation, superseded-history suppression, and
  re-verification planning.

## 0.10.0 - 2026-08-11

### Added

- A deterministic AI Agent Forensics Ontology that connects selected
  workspaces, sessions, source artifacts, versioned requirements, evidence
  anchors, delegated goals, criteria, reviews, workspace snapshots, and latest
  completion-gate receipts.
- `ontology build` and `ontology query` commands, including open-requirement,
  node status/type, predicate, and related-node filters.
- Versioned ontology and query JSON Schema contracts plus integrity-checked
  session-audit discovery APIs.

### Security

- Ontology exports omit raw goal, requirement, review, evidence-reference,
  session-ID, source-name, and workspace-path text by default. Content and paths
  require separate explicit disclosure flags, and raw transcripts are never
  exported.
- Every graph edge carries its canonical source-document digest. Goal, review,
  and audit state is loaded through bounded readers with declared digest
  verification; unsupported or tampered state fails closed.
- New completion-gate receipts carry a canonical receipt digest that is checked
  on load. Legacy undigested receipts remain available to status views but are
  explicitly omitted from ontology exports.
- Gate receipts and independent review confidence now retain the successful
  check IDs, not only a validation count, so the recorded mechanical scope is
  inspectable.

### Validation

- Added contract, privacy-default, deterministic-digest, relationship,
  tamper-rejection, symlink-rejection, query, and end-to-end CLI regression
  coverage for the ontology workflow.

## 0.9.0 - 2026-08-10

### Added

- `verify-current` one-command workflow that selects the exact active Codex
  thread or a recent session with a matching recorded workspace and then runs
  requirement recovery plus independent result review.
- Human-labelled calibration suites and reports for requirement status accuracy,
  active precision/recall, false-pass, indeterminate, latency, and cost metrics,
  including threshold enforcement and Wilson intervals.
- Explicit Codex-and-Claude `consensus` review. Criterion disagreement becomes
  `indeterminate` and remains visible instead of being averaged into a pass.
- Multi-workspace text, JSON, and standalone HTML dashboards with raw paths
  omitted by default.
- Bounded multi-sample `compatibility` checks for parser coverage, partial
  inputs, unsupported record families, and parse failures.

### Changed

- Project setup can configure the semantic reviewer and bounded retry count
  directly with `--session-reviewer` and `--session-max-retries`.
- Standalone review and native Stop-hook continuation are documented as separate
  repair boundaries; neither path grants new write authority.
- The public contract bundle now includes calibration suite/report, dashboard,
  compatibility, and one-command verification schemas.

### Security

- Generated calibration labels cannot be scored until explicit human-review
  markers are removed, preventing model predictions from becoming their own
  ground truth by default.
- Workspace session auto-selection uses bounded leading metadata and exact or
  descendant working-directory matches; it never falls back to a shared
  account's globally newest session.
- Cross-vendor disagreement fails closed as `indeterminate`, and consensus mode
  requires both authenticated CLIs instead of silently degrading to one.

### Validation

- The local suite passed 165 tests together with Ruff and strict mypy checks.

## 0.8.0 - 2026-08-10

### Added

- Opt-in Stop-time semantic completion assurance for Codex and Claude Code. A
  fresh requirement extractor and a separate read-only reviewer run only after
  deterministic project evidence is current.
- Bounded continuation feedback: failed criteria return to the working agent,
  while repeated, indeterminate, or unavailable reviews end in `NEEDS_REVIEW`
  instead of an unbounded repair loop.
- Digest-only user-prompt and subagent lifecycle evidence for invalidating stale
  semantic passes without persisting raw hook text in the completion ledger.
- The `assure-agent-completion` Skill for choosing between one-off audits and a
  persistent automatic completion gate.

### Changed

- Gate policy can configure semantic assurance independently as `off`,
  `advisory`, or `enforce`, with explicit reviewer, timeout, budget, and retry
  bounds. Existing policies retain the model-free `off` behavior.
- Session audits can exclude exact SessionSleuth continuation messages so
  tool-generated repair feedback is not recovered as a new user requirement.
- Reviewer child processes identify themselves to native hooks, preventing
  recursive completion audits.
- Deterministic policy replay reports semantic configurations as non-replayable
  rather than fabricating an LLM verdict.
- A well-formed `nice` scheduling wrapper is normalized when matching configured
  validation commands, so low-priority shared-server checks retain their policy
  identity without accepting shell-control bypasses.

### Security

- Mechanical checks always run before provider-backed semantic review, and a
  reviewer runtime failure becomes bounded gate evidence instead of silently
  allowing completion in enforce mode.
- Automatic semantic assurance remains disabled by default because it can send
  redacted task context to the user's configured Codex or Claude Code provider.

### Validation

- The local suite passed 153 tests; Ruff, mypy, public-hygiene scanning, sdist
  and wheel builds, installed-wheel CLI smoke tests, and wheel-content checks
  also passed.
- Two fresh Codex dogfood reviews correctly refused a clean pass when the first
  goal included an out-of-workspace report and the second lacked state-bound
  mechanical evidence. These are defect-discovery cases, not accuracy metrics.

## 0.7.0 - 2026-08-10

### Added

- `audit-session --current` resolves the exact active Codex artifact from
  `CODEX_THREAD_ID` without guessing from the globally newest file.
- Audit-oriented bounded acquisition hashes every source byte and classifies
  every valid record while retaining only requirement-bearing messages. This
  supports logs up to 512 MiB and 500,000 records with a 20,000-record retained
  evidence bound.
- Current Codex record adapters for custom tool calls, tool search, web search,
  patch results, context compaction, thread settings, rollback, and abort events.

### Changed

- Session extraction keeps every authoritative user request but only the two
  most recent assistant messages before each request, preventing long commentary
  streams from exhausting the prompt bound.
- Codex `event_msg:user_message` is authoritative when present; response-item
  environment and instruction envelopes are no longer misclassified as human
  requests.
- `doctor` uses the bounded audit acquisition profile, reports warning counts,
  warns on world-readable session artifacts, and can schema-check long current
  sessions without building a full timeline.

### Validation

- A 197 MiB, 132,544-valid-record Codex 0.144.6 artifact was classified at
  100% known-schema coverage in 2.7 seconds with about 63 MiB maximum RSS; 26
  malformed source lines remained visible and correctly made it partial.
- A real authenticated Codex-to-Codex audit over a non-Git fixture first
  returned `indeterminate` for an unprovable provenance constraint, then passed
  both final-state requirements after that constraint was removed.

## 0.6.0 - 2026-08-10

### Added

- `audit-session` reconstructs active, superseded, and cancelled user
  requirements from one or more ordered Codex or Claude Code artifacts, then
  verifies the active set against a separate Git or bounded non-Git workspace.
- A fresh structured-output requirement historian and a separate fresh
  read-only completion reviewer, with automatic same-agent extraction and
  cross-vendor review preference when both CLIs are installed.
- Private session-audit receipts with source-record evidence references,
  parser coverage, workspace bindings, requirement-level review results,
  persistent delegation inbox integration, and a bundled JSON Schema.
- The `audit-agent-session` Codex Skill for low-friction, shared-account-safe
  invocation without manually rewriting the original goal.

### Security

- Session text is secret, Korean-PII, home-path, and control-character redacted
  before semantic extraction; raw transcript text is not persisted in the
  audit receipt.
- Goal extraction runs from an empty private directory and treats transcript
  content as untrusted data instead of reading the target workspace.
- Session sources and private delegation state roots inside the reviewed
  workspace are rejected to prevent raw-log exposure and self-invalidating
  receipt writes.
- Material requirement-recovery uncertainty is forwarded to the separate
  semantic reviewer as an explicit constraint instead of being resolved by
  Python string rules.
- Partial parser coverage, low-confidence active requirements,
  extraction/review workspace changes, and unavailable mutation monitoring
  force `indeterminate` even when a model reports `pass`.

## 0.5.0 - 2026-08-10

### Added

- Explicit delegation review for bounded non-Git directories. Filesystem mode
  hashes regular-file content, directory structure, modes, and symlink targets
  without requiring `git init`, a commit, or a remote repository.
- Recursive Linux mutation watches for bounded filesystem review, including
  empty directories and change-then-restore detection.

### Changed

- Review receipts distinguish Git evidence from `filesystem` final-state-only
  evidence and record `filesystem_final_state_only` instead of implying that a
  non-Git snapshot attributes changes to a particular agent session.
- The Codex review adapter applies the official non-Git repository-check
  override only for filesystem-mode reviews.
- Filesystem review fails closed for unsupported special files, unstable paths,
  more than 10,000 entries, files over 8 MiB, or more than 32 MiB of content.

## 0.4.0 - 2026-08-09

### Added

- Private delegation goal contracts with explicit or goal-only completion
  criteria, digest verification, schema contracts, and persistent follow-up
  inbox states.
- Explicit `sessionsleuth review` workflow with fresh read-only Codex and Claude
  Code adapters, strict criterion-level `pass`, `fail`, and `indeterminate`
  output, cross-vendor confidence metadata, timeout, Claude budget bounds, and
  one recorded same-provider fallback when the preferred auto reviewer is not
  available or authenticated.
- State-bound semantic review receipts that combine bounded repository evidence,
  an exact-state mechanical gate receipt when available, and before/after
  workspace snapshots.
- Linux sticky mutation monitoring across the review interval without retaining
  event paths, including change-then-restore detection and fail-closed behavior
  when the monitor is unavailable.
- Korean product brief covering the development rationale, target users, demo
  flow, differentiation, trust boundaries, dogfood metrics, and next priorities.

### Changed

- Strengthened the gate workspace digest from `HEAD` plus porcelain path state
  to `HEAD`, binary tracked diff, and bounded untracked file or symlink
  content. Successive edits to one already-dirty path now invalidate stale
  evidence.
- Extended the bounded process runner with private-file-backed stdin so reviewer
  prompts do not appear in process arguments.

### Security

- A workspace change during semantic review always downgrades the final result
  to `indeterminate`, even if the model returned `pass`.
- Reviewer output must cover each original criterion exactly once, and the
  deterministic aggregate cannot be overridden by an inconsistent model-level
  verdict.

## 0.3.0 - 2026-08-07

### Added

- Bounded, read-only gate-policy coverage audit that classifies Git-tracked
  paths as explicit checks, reviewed exemptions, or generic fallback, with a
  machine-readable schema and optional CI failure.
- Opt-in commit-bound CI evidence with strict repository trust policy, GitHub
  artifact-attestation verification, GitLab/generic HMAC verification, private
  receipts, clean-worktree gate integration, and machine-readable contracts.
- Bounded gate-policy cohort replay for enforcement mode and retry changes, with
  baseline calibration and explicit indeterminate outcomes when privacy-omitted
  paths, commands, or external CI receipts are required.

### Changed

- Reject configured policy commands containing shell control, pipeline, or
  redirection operators during policy loading rather than only rejecting them
  as runtime evidence.
- Preserve leading dots in hidden file and directory names during policy path
  matching; only an exact `./` prefix is normalized.
- Share a bounded, shell-free subprocess runner and harden private JSON state
  reads against symlinks, oversized input, and concurrent changes.

## 0.2.0 - 2026-08-06

### Added

- Native Claude Code and Codex lifecycle-hook adapters for evidence-gated
  completion.
- Strict project policy with path-to-check mapping, advisory/enforce modes,
  document-only exemptions, and bounded automatic continuation.
- Private raw-free event ledger with domain-separated hashes, per-session chain
  integrity, Git-state binding, and versioned gate receipts.
- Idempotent project/user setup, dry run, status, timestamped config backup, and
  handler-only uninstall while preserving unrelated settings.
- Gate policy and receipt JSON Schemas plus operational, privacy, threat-model,
  compatibility, and Korean-language documentation.
- Release automation, validation documentation, and public compatibility policy.

## 0.1.0 - 2026-08-05

### Added

- Zero-instrumentation Claude Code and Codex CLI session adapters.
- Bounded, read-only JSONL acquisition and automatic local discovery.
- Privacy-minimized normalized event timeline with source and event hashes.
- Sixteen deterministic security and reliability rules with evidence links.
- JSON, Markdown, text, and standalone HTML reports.
- SHA-256 event chains, report verification, optional HMAC seals, and source
  digest checks.
- Integrity-checked report comparison without a composite score.
- Bundled report, event, comparison, and doctor JSON Schemas.
- Private no-overwrite report storage and environment diagnostics.
