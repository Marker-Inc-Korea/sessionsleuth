# Evidence-Gated Completion

SessionSleuth Gate connects to Claude Code and Codex lifecycle hooks. It records
privacy-minimized evidence after relevant tool calls and evaluates that evidence
when the agent attempts to stop.

The default gate is deterministic. It does not call an LLM, execute policy
commands, or ask the same agent to score its own answer. A separate
`session_audit` policy is available as an opt-in semantic assurance layer. It
runs only after mechanical evidence is current and uses fresh requirement and
read-only reviewer contexts rather than the working agent's self-report.

## Decision Flow

```mermaid
flowchart LR
    A[Native tool-result hook] --> B[Classify mutation, validation, risk]
    B --> C[Hash-chained private ledger]
    C --> D[Stop hook]
    D --> E[Load project policy]
    O[Verified commit-bound CI receipt] --> F
    E --> F[Compare final mutation, checks, Git state]
    F -->|fresh evidence| G[PASS receipt]
    F -->|missing evidence| H[BLOCK with exact next action]
    H --> I[Agent validates or fixes]
    I --> A
    H -->|retry limit| J[NEEDS_REVIEW receipt]
    G --> K{Session audit enabled?}
    K -->|no| L[Allow Stop]
    K -->|yes| M[Fresh historian and read-only reviewer]
    M -->|pass| L
    M -->|fail or indeterminate| H
```

## Setup

Install the package before registering hooks. A project-scoped configuration is
shareable and invokes the `sessionsleuth` executable from `PATH`:

```bash
sessionsleuth setup --agent auto --scope project --mode advisory
sessionsleuth status
```

Enable automatic semantic assurance separately and begin in advisory mode:

```bash
sessionsleuth setup --agent auto --scope project --mode advisory \
  --session-audit advisory
```

Select a strict cross-vendor review and an explicit retry bound during initial
policy creation when the extra provider call is acceptable:

```bash
sessionsleuth setup --agent auto --scope project --mode advisory \
  --session-audit advisory --session-reviewer consensus \
  --session-max-retries 2
```

`consensus` requires both CLIs to be installed and authenticated. Any criterion
disagreement becomes `indeterminate`, which blocks in enforce mode and remains
visible in advisory mode.

`session_audit` is off by default. Enabling it normally makes two provider-backed
agent calls when the current requirement or workspace state lacks a fresh pass;
consensus review makes three calls by adding a second workspace reviewer.
The Stop hook may therefore take several minutes. A failed or indeterminate
result is returned as continuation feedback to the working agent. Repeated
failure is bounded and ends as `NEEDS_REVIEW` rather than looping indefinitely.

Use `--dry-run` to inspect target files without writing. Existing JSON settings
are parsed strictly, retained, and backed up before modification. Setup is
idempotent. Native agent hook trust still applies, so restart the agent and
review its trust prompt after installation.

Codex loads project-local configuration only after the directory itself is
trusted. `--dangerously-bypass-hook-trust` bypasses hook-definition review for
vetted automation but does not make an untrusted directory's project config
active.

User-scoped setup writes to `~/.claude/settings.json` and/or
`$CODEX_HOME/hooks.json` (normally `~/.codex/hooks.json`):

```bash
sessionsleuth setup --agent codex --scope user --mode advisory
```

Remove only SessionSleuth handlers:

```bash
sessionsleuth uninstall --agent auto --scope project
```

Uninstall deliberately retains the project policy, private ledger, receipts,
and timestamped config backups.

## Policy Contract

The project policy is `.sessionsleuth/policy.json`. JSON keeps the runtime free
of third-party dependencies and allows strict duplicate-key rejection.

```json
{
  "schema": "sessionsleuth.gate-policy.v1",
  "mode": "enforce",
  "max_retries": 3,
  "allow_unverified_paths": [
    "**/*.md",
    "LICENSE"
  ],
  "session_audit": {
    "mode": "advisory",
    "max_retries": 2,
    "timeout_seconds": 300,
    "max_budget_usd": 2.0,
    "extractor": "auto",
    "reviewer": "auto"
  },
  "checks": [
    {
      "id": "python-tests",
      "command": "python3 -m pytest",
      "paths": [
        "**/*.py",
        "pyproject.toml",
        "tests/**"
      ],
      "required": true
    }
  ]
}
```

The entire `session_audit` object is optional. When present, all fields are
required so cost, timeout, reviewer selection, and retry behavior cannot fall
back silently. `auto` prefers a fresh context and cross-vendor reviewer when
available. Provider authentication and data handling remain those of the
installed Codex or Claude Code CLI.

`sessionsleuth policy init` suggests checks from bounded project markers. It
never overwrites an existing policy. `policy validate` rejects unknown fields,
duplicate IDs, unsupported schemas, unsafe files, shell control operators in
configured commands, and out-of-range retry limits.

Commands are compared as shell-parsed argv prefixes. Commands containing shell
control, pipeline, or redirection operators are not accepted as check evidence,
which prevents constructs such as `pytest || true` from masking a failed exit.
Project-controlled regular expressions are not evaluated. A well-formed `nice`
wrapper with a numeric adjustment is removed before comparison, allowing the
same configured check to run at low priority on a shared server; unknown wrapper
options are not normalized. The gate never runs a configured command itself; it
tells the agent which explicit command must produce a successful native tool
result. This prevents a repository from turning hook installation into implicit
code execution.

When a mutation path is unknown, every required check is conservatively pending.
When no checks are configured, a non-exempt mutation requires a recognized
test, lint, type-check, or build command. A missing policy always falls back to
advisory mode rather than unexpectedly enabling enforcement.

## Policy Coverage Audit

A syntactically valid policy can still leave parts of a repository without an
explicit path-to-check mapping. Inspect that gap before enabling enforcement:

```bash
sessionsleuth policy audit --show-paths
sessionsleuth policy audit --fail-on-fallback --format json
sessionsleuth schema gate-policy-audit
```

The audit invokes only `git -c core.fsmonitor=false ls-files -z --cached
--full-name` with fixed, shell-free argv after resolving the worktree root.
It does not read tracked file contents and never executes a configured policy
command. Inputs are bounded to 100,000 paths, 8 MiB of path data, and a
five-second Git call. Non-Git repositories, non-UTF-8 paths, malformed output,
and exceeded bounds fail explicitly.

Each tracked path receives exactly one classification using the live gate's
precedence:

| Classification | Meaning |
|---|---|
| `explicit_required` | At least one required check explicitly maps the path |
| `exempt` | A reviewed `allow_unverified_paths` pattern matches first |
| `generic_fallback` | No explicit mapping exists; the live gate accepts only a recognized generic test, lint, type-check, or build result |

`--fail-on-fallback` returns exit 1 when any generic fallback remains, making
policy completeness enforceable in CI. This is coverage of policy mappings,
not evidence that the mapped test suite is adequate. Default reports retain
only domain-separated path hashes for up to 50 fallback samples. Raw relative
paths are included only with `--show-paths`; treat that output as potentially
confidential.

## Policy Replay

Before changing enforcement mode or retry limits, replay a candidate against
the workspace's bounded private ledger cohort:

```bash
sessionsleuth policy replay \
  --baseline baseline-policy.json \
  --candidate candidate-policy.json \
  --fail-on-indeterminate
```

The replay first reproduces every baseline gate decision. Mode and retry changes
are exact only while required path and normalized command contracts remain
equivalent. Because the ledger omits raw paths, commands, and external CI
receipts, changes that need those values return `indeterminate` rather than a
fabricated candidate verdict. See [Gate Policy Replay](POLICY_REPLAY.md).

## Verdicts

| Verdict | Meaning | Agent behavior |
|---|---|---|
| `pass` | No relevant mutation is pending, or all required evidence is fresh | Stop normally |
| `advisory` | Evidence is missing but policy mode is advisory | Stop with a warning |
| `block` | Enforced evidence is missing and retry budget remains | Continue with an actionable reason |
| `needs_review` | The same unresolved evidence cycle exceeded `max_retries` | Stop automatic continuation and request manual review |

Changing files after a passing check makes the relevant check pending again.
A new non-control user prompt, a completed subagent, or a workspace mutation
makes an enabled session audit stale. SessionSleuth records only prompt hashes
and subagent locator hashes in the gate ledger; requirement text is recovered
from the bounded native transcript during the independent audit. Tool-generated
continuation feedback is hash-matched and excluded from the next requirement
ledger so it is not mistaken for a new user request.
A document-only change can remain exempt if every observed path matches
`allow_unverified_paths`. A Git state change without a corresponding observed
mutation is not silently accepted.

An opt-in CI receipt can satisfy a named required check only when its issuer,
repository, check ID, policy digest, trust-policy digest, expiry, and current
commit all match and the worktree is clean. CI evidence never satisfies the
anonymous generic fallback. See [Commit-Bound CI Evidence](CI_EVIDENCE.md).

## Evidence Storage

Private state defaults to:

```text
${XDG_STATE_HOME:-~/.local/state}/sessionsleuth/
  <workspace-sha256>/
    ci/
      <verification-receipt-sha256>.json
    <agent-session-sha256>/
      events.jsonl
      latest-receipt.json
```

Directories use mode `0700`; files use mode `0600`. The event ledger is
append-only and hash chained. The retry count is derived from consecutive gate
decisions with the same evidence-cycle digest rather than trusted from a
separate mutable counter. Gate receipts include policy digest, event-chain head,
evidence-cycle digest, check IDs, mutation and validation counts, state-binding
quality, successful check IDs, Git state digest, and bounded retry count.
Receipts created by v0.10.0
or later also carry a canonical receipt digest; a present but invalid digest is
rejected. Older undigested receipts remain readable for status compatibility but
are not accepted into the agent-forensics ontology as verified evidence.

The Git digest includes `HEAD`, the bounded binary tracked diff, and bounded
untracked regular-file or symlink content. It therefore
distinguishes successive content edits to the same already-dirty path. A
tracked diff over 16 MiB, an untracked file over 8 MiB, more than 32 MiB of
untracked content, more than 10,000 untracked files, an unsafe file type, or an
unstable read makes the snapshot incomplete rather than silently weakening the
digest. The changed-entry value is conservative: every untracked path plus one
when any tracked diff exists; clean-state checks rely only on zero versus
non-zero.

The gate processes native payload content transiently but does not persist:

- prompts or assistant messages;
- transcript paths;
- tool inputs or outputs;
- command strings;
- raw tool-use IDs;
- file paths.

It persists domain-separated hashes, path-set hashes, check IDs, status,
structural counts, and coarse security observation codes.

## Agent Adapters

| Agent | Events | Adapter behavior |
|---|---|---|
| Claude Code | `SessionStart`, `UserPromptSubmit`, `SubagentStart`, `SubagentStop`, `PostToolUse`, `PostToolUseFailure`, `Stop` | Successful and failed tools arrive as separate events |
| Codex | `SessionStart`, `UserPromptSubmit`, `SubagentStart`, `SubagentStop`, `PostToolUse`, `Stop` | Shell success is accepted only when structured result status supports it |

The `Stop` contract is shared: `decision: "block"` and `reason` ask the agent
to continue. Transcript files are not the gate's primary contract because their
formats and Stop-time freshness are not stable. The payload's session, tool,
result, final-message, and workspace fields are normalized by agent-specific
adapters.

## Operational Boundaries

- Gate evidence is agent-reported local evidence, not endpoint attestation.
- A GitHub-attested CI artifact authenticates the configured workflow identity,
  not test adequacy; HMAC evidence additionally trusts every shared-key holder.
- A passing test does not prove the test suite is sufficient.
- Security observations are included in the receipt but do not automatically
  block completion in policy v1; unresolved security intent requires analyst
  context that the current contract cannot represent safely.
- Hosted tools outside a vendor's native hook coverage are not observed.
- Non-Git workspaces use ledger ordering without a complete workspace digest.
- A hook or policy failure issues a visible untrusted-receipt warning rather
  than creating an unbounded fail-closed loop.
- Heavy validation remains subject to the repository's execution policy. The
  hook does not bypass Slurm, CI, sandbox, or shared-server constraints.
- Automatic session audit sends redacted transcript messages and bounded review
  evidence to configured agent providers. It is not suitable for a repository
  until that data flow, latency, and cost have been reviewed.
- Provider-backed semantic review is not reproduced by deterministic policy
  replay. A policy cohort with `session_audit` enabled is reported as
  `indeterminate` rather than fabricating a counterfactual LLM verdict.

Use `sessionsleuth schema gate-policy`, `sessionsleuth schema
gate-policy-audit`, `sessionsleuth schema gate-policy-replay`, and
`sessionsleuth schema gate-receipt` for machine-readable contracts.
