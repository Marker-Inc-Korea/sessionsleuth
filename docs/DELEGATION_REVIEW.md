# Independent Delegation Review

Delegation review answers a narrower question than a general code review:

> Does the exact current workspace state satisfy what I delegated, and what
> still needs my attention?

It complements SessionSleuth's deterministic completion gate. The gate checks
whether configured validation is fresh; the reviewer assesses natural-language
intent. Neither substitutes for the other.

## Primary Workflow

Run the command after a normal Codex or Claude Code task:

```bash
sessionsleuth review \
  --goal "Add bounded CSV import with duplicate-row rejection" \
  --criterion "Malformed and oversized input is rejected" \
  --criterion "Regression tests cover duplicates and valid input"
sessionsleuth inbox
```

When invoked inside an agent environment, `--worker auto` detects Codex or
Claude Code. `--reviewer auto` prefers the other installed provider. This is a
default confidence improvement, not a requirement:

```bash
# Fresh Claude review after Codex work
sessionsleuth review --goal-file task.md --worker codex --reviewer claude

# Fresh Codex context can also review Codex work
sessionsleuth review --goal-file task.md --worker codex --reviewer codex
```

The same-provider path separates context but not vendor/model failure modes.
Receipts record whether the review was cross-vendor instead of presenting both
paths as equally independent.

With `--reviewer auto` and no model override, an unauthenticated, failed, or
timed-out preferred reviewer falls back once to the other installed CLI. The
receipt records `preferred_reviewer_unavailable` and the original error code.
An explicitly selected reviewer never changes silently.

If a release or handoff has a completion evidence case, verify and expose its
bounded metadata to the reviewer with `--evidence-case`. Use
`--evidence-case-hmac-key-file` when the case is sealed. Case verification and
current-workspace binding happen before goal creation and provider invocation;
a failed case therefore cannot become semantic evidence or create a new pending
goal. The provider receives only the minimized case summary described in
[Completion Evidence Case](EVIDENCE_CASE.md), not the manifest or artifact
bytes.

## Decision Flow

```mermaid
flowchart LR
    A[Delegated objective] --> B[Private goal contract]
    B --> C[Exact bounded Git or filesystem snapshot]
    C --> W[Sticky workspace mutation monitor]
    C --> D[Fresh read-only reviewer]
    E[Current gate receipt] --> D
    F[Bounded status and diff] --> D
    D --> G[Criterion verdicts]
    G --> H[Second content snapshot]
    H -->|unchanged| I[Review receipt]
    H -->|changed| J[INDETERMINATE]
    I --> K[Delegation inbox]
    J --> K
```

Each criterion receives one of three verdicts:

| Verdict | Meaning |
|---|---|
| `pass` | The reviewer found direct implementation and validation evidence |
| `fail` | The workspace contains evidence of a concrete unmet criterion |
| `indeterminate` | The available evidence cannot establish the answer safely |

Any failed criterion makes the overall result `fail`. Otherwise, any
indeterminate criterion makes it `indeterminate`. A model cannot return an
overall pass that overrides a failed or indeterminate criterion.

## State Binding

For a Git workspace, the review snapshot hashes:

- current Git `HEAD` or the unborn state;
- the binary tracked diff against `HEAD`;
- path and content of bounded untracked regular files;
- path and target of bounded untracked symlinks.

Tracked diff input is limited to 16 MiB. Untracked content is limited to 8 MiB
per file, 32 MiB total, and 10,000 files. Exceeded, unsafe, unavailable, or
unstable input makes the snapshot incomplete and prevents review. The reviewer
receives a smaller bounded textual diff and can use its read-only workspace
tools for targeted inspection. `changed_entries` is a conservative clean/dirty
count: untracked path count plus one when any tracked diff exists.

For a non-Git directory, explicit review switches to a bounded final-state
filesystem snapshot without requiring `git init`. It hashes:

- relative paths and modes of regular files, directories, and symlinks;
- regular-file content, up to 8 MiB per file and 32 MiB total;
- symlink targets without following them;
- empty directories and nested structure, up to 10,000 entries and depth 256.

Special files, unstable reads, unsafe path traversal, or exceeded bounds make
the snapshot incomplete and prevent review. Nested `.git` metadata directories
are omitted. A filesystem receipt has `kind=filesystem` and reason code
`filesystem_final_state_only`: it can support a claim about the current final
state, but it cannot prove which session or person created that state. Native
gate and CI semantics remain Git-only; filesystem fallback is enabled only by
explicit delegation review.

On Linux, SessionSleuth also installs inotify watches on the workspace root and
the relevant bounded subdirectories before the first
snapshot. Write, attribute, create, delete, and move events are sticky for the
whole review. A file changed and restored before the second snapshot therefore
still makes the result `indeterminate`. No event path is retained.

The same snapshot is taken after the agent exits. If the digest changes, the
final receipt is `indeterminate` even when the model claimed `pass`. If the
sticky monitor is unavailable or exceeds its path/watch bounds, a model pass is
also downgraded instead of silently relying only on endpoint snapshots.

## Reviewer Isolation

| Adapter | Invocation controls |
|---|---|
| Codex | `exec`, ephemeral session, ignored user config and exec rules, read-only sandbox, structured output schema |
| Claude Code | print mode, no session persistence, safe mode, `dontAsk`, only `Read`, `Glob`, and `Grep`, JSON schema, budget cap |

Both adapters use fixed argv without a shell, bounded stdin/stdout, a hard
timeout, and a private temporary directory. They do not receive write tools
from SessionSleuth. A compromised executable or upstream sandbox defect remains
outside this trust boundary, which is why the second workspace snapshot is
mandatory.

## Prompt-Injection Boundary

The goal contract is marked authoritative. Repository files, diffs, comments,
test names, and generated text are marked untrusted evidence and may not issue
reviewer instructions. This reduces accidental instruction following but does
not prove prompt-injection resistance. A semantic verdict is probabilistic and
the receipt always records `semantic_verdict_is_ground_truth=false`.

Use deterministic checks, trusted CI, and human approval for security-sensitive
deployment decisions. Treat `indeterminate` as an honest outcome, not a failure
to coerce into pass.

## Private State And Network Disclosure

Goals and reviews are stored under the workspace's private state directory:

```text
${XDG_STATE_HOME:-~/.local/state}/sessionsleuth/
  <workspace-sha256>/delegations/<goal-id>/
    goal.json
    latest-review.json
    reviews/<review-id>.json
```

Directories use mode `0700`; JSON files use mode `0600`. Unlike the raw-free
gate ledger, these files intentionally contain the objective, criteria, model
summary, evidence references, and recommended actions so follow-up remains
usable. They may contain confidential information.

The state root must remain outside the reviewed workspace. SessionSleuth rejects
an in-workspace `SESSIONSLEUTH_STATE_HOME` before creating a goal because goal
or receipt writes would otherwise alter the state being reviewed.

The explicit `review` command launches the selected installed CLI. The provider
may receive the goal, bounded Git or filesystem evidence, and files inspected by
read-only tools. Forensic, gate, policy, and inbox-only commands remain local.

## Retry And Automation

If invocation or output validation fails, the goal remains `pending`:

```bash
sessionsleuth inbox
sessionsleuth review --goal-id GOAL_ID --reviewer claude
```

A valid non-pass review exits with status 1. Contract, process, authentication,
or state errors exit with status 2. This makes the command usable in scripts
without treating reviewer availability as a semantic failure.

Standalone `sessionsleuth review` does not resume or grant write access to the
implementation agent. Recommended actions remain visible in the inbox for the
user or calling orchestrator.

The separately installed native completion gate can return failed criteria to
the already-running working agent through its Stop-hook continuation mechanism.
That path inherits the agent's existing permissions, never grants new write
authority, excludes its own feedback from requirement recovery, limits retries,
and ends as `NEEDS_REVIEW`. It is not a general-purpose process launcher and
does not reopen a completed standalone review.

Use `--reviewer consensus` when both Codex and Claude Code must review the same
criteria. Both run in separate fresh read-only contexts. A criterion retains a
verdict only when they agree; disagreement becomes `indeterminate` and records
`reviewer_disagreement`.

## Confidence Labels

A receipt records independently inspectable dimensions instead of one score:

- whether criteria were explicit or generated from a goal-only fallback;
- whether the reviewer used a fresh context;
- whether worker and reviewer were different vendors;
- whether the workspace stayed unchanged during review;
- whether the sticky mutation monitor was available and observed an event;
- whether a mechanical gate receipt matched the exact reviewed state;
- whether an optional completion case was deterministically verified and what
  current gate/CI checks and explicit artifact hashes it actually contains;
- model and criterion verdicts, evidence, risks, and reason codes.

The initial workflow is experimental. Promotion requires measured false-pass,
reopen, indeterminate, latency, cost, and follow-up-capture behavior from real
delegated tasks rather than synthetic reviewer outputs alone.
