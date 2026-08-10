# Session Requirement Audit

`sessionsleuth audit-session` answers a different question from ordinary code
review: **what did the user ask across the conversation, which requests still
apply, and does the current workspace satisfy all of them?**

It is intended for long or resumed Codex and Claude Code tasks where an early
request can be replaced, cancelled, or buried by later discussion. The user does
not have to rewrite the goal before verification.

## Execution Model

One audit uses two explicit semantic agent invocations plus deterministic
evidence controls:

1. SessionSleuth acquires one or more JSONL artifacts with file, record, line,
   and message bounds and computes each source SHA-256. Audit acquisition hashes
   every byte and classifies every valid record while retaining only bounded
   requirement-bearing records in memory.
2. It normalizes user and assistant messages, removes recognized secrets,
   Korean PII, home paths, and control characters, and assigns stable `M0001`
   evidence IDs.
3. A fresh requirement historian runs from an empty private directory. It
   classifies requirements as `active`, `superseded`, or `cancelled`, records
   uncertainty and confidence, and must cite at least one known user message for
   every requirement.
4. Deterministic validation rejects unknown evidence IDs, missing user evidence,
   invalid replacement links, gaps in requirement IDs, and oversized output.
5. Active requirements become a private delegation goal. Material recovery
   uncertainties are attached as explicit constraints. A separate fresh
   read-only agent reviews the bounded Git or non-Git workspace criterion by
   criterion.
6. Content snapshots and a Linux sticky mutation monitor bind both phases to an
   unchanged workspace. The audit, delegation goal, and review receipt are
   stored in private state and appear in `sessionsleuth inbox`.

The LLMs perform requirement interpretation and implementation review. The
Python rules do not pretend to understand whether source code satisfies a
natural-language request; they validate provenance, output contracts, state
binding, and conservative verdict aggregation.

With both CLIs installed, `auto` normally uses a fresh instance of the session's
own agent for requirement recovery and prefers the other vendor for workspace
review. With one CLI, the two roles still run as separate non-persistent
invocations and the receipt records `cross_vendor=false`.

## Basic Use

The log and workspace are independent paths:

```bash
sessionsleuth audit-session --current --workspace /path/to/workspace

# Or provide an exact artifact from a normal shell.
sessionsleuth audit-session \
  /path/to/codex/rollout-session.jsonl \
  --workspace /path/to/workspace
```

`--current` is available only for Codex invocations that inherit a valid
`CODEX_THREAD_ID`, such as the bundled Skill. It exact-matches that ID to one
artifact filename. It fails rather than falling back to newest-file selection.

For a task continued across sessions, supply artifacts in conversation order:

```bash
sessionsleuth audit-session \
  /path/to/earlier.jsonl \
  /path/to/later.jsonl \
  --workspace /path/to/workspace \
  --format json
```

The command supports a normal Git worktree and a bounded plain directory. A
non-Git result describes final-state satisfaction only; it cannot attribute a
file to one session or reconstruct a diff baseline. No `git init` is required.

Keep source artifacts and `SESSIONSLEUTH_STATE_HOME` outside the reviewed
workspace. The command rejects either one inside the target so a reviewer cannot
read the unredacted source and private receipt writes cannot invalidate the state
they describe.

The session does not need to be deleted, committed, or moved. An audit of an
active session is point-in-time: its source SHA-256 covers only the transcript
prefix acquired at that run. Audit again after later instructions or edits.

SessionSleuth does not infer reliable project boundaries inside one artifact
that deliberately mixes unrelated tasks. Such an audit recovers the combined
request history and can make unrelated requirements fail against one workspace.
Use task-specific artifacts, or use `review` with an explicit goal when the
selected conversation is not scoped to the target work.

## Verdict Policy

The model can return `pass`, `fail`, or `indeterminate` for each active
requirement. SessionSleuth then applies fail-closed conditions. A semantic pass
cannot remain `pass` when any of the following applies:

- one source was only partially acquired or parsed;
- an active requirement has low extraction confidence;
- the target workspace changed during extraction or review;
- sticky mutation monitoring observed a change-then-restore event;
- required mutation monitoring was unavailable.

Redaction is recorded as `session_transcript_redacted` but does not by itself
force indeterminate. A redacted value can still make the requirement ambiguous;
the historian must then report that uncertainty. Non-material implementation
freedom remains visible in the ledger without forcing the final verdict.
Material uncertainty is included in the reviewer contract and recorded as
`ambiguous_session_goal_ledger`; the deterministic layer does not decide its
semantic effect.

Use the machine-readable contract for integrations:

```bash
sessionsleuth schema session-audit
```

## Shared Accounts

Do not select the globally newest artifact when several people share one Unix
account. Supply an exact path, or for the current Codex session match the exact
`CODEX_THREAD_ID` with `--current` under
`${CODEX_HOME:-$HOME/.codex}/sessions`. If ownership or
ordering is ambiguous, stop and select the artifacts explicitly rather than
reading unrelated transcripts.

Session timestamps in directory names and filenames are source organization,
not proof of ownership. The audit binds source contents by SHA-256.

## Codex Skill

The repository includes `skills/audit-agent-session`. For a project-scoped
installation, copy it to the target workspace's `.agents/skills` directory and
launch Codex from that workspace:

```bash
mkdir -p /path/to/project/.agents/skills
cp -R skills/audit-agent-session /path/to/project/.agents/skills/
cd /path/to/project
PATH="/path/to/sessionsleuth-venv/bin:$PATH" codex
```

Codex discovers project skills from `.agents/skills`. A personal installation
can instead use `$HOME/.agents/skills`, but do not use that shared location when
several people operate the same Unix account. Codex normally detects skill
changes automatically; restart it if the skill does not appear in `/skills`.

Then invoke it explicitly:

```text
$audit-agent-session 이 작업 세션의 이전 요청까지 복원해서 현재 폴더를 검증해줘.
```

The Skill is a low-friction orchestrator, not the assurance boundary. The core
CLI supplies bounded acquisition, structured schemas, hashes, mutation checks,
private persistence, repeatable exit codes, and an inbox usable outside one
chat context. A prompt-only Skill cannot provide those properties by itself.

## Privacy, Cost, And Limits

Raw transcript text is not stored in the audit receipt, but redacted message
text is sent to the configured requirement-extractor provider. The reconstructed
objective and requirement text are retained in private state because follow-up
is impossible without them. The reviewer provider receives the reconstructed
goal, bounded workspace evidence, and files it inspects with read-only tools.

One audit can therefore make two billable provider calls. `--max-budget-usd`
is a per-invocation Claude cap; Codex uses the authenticated CLI's normal account
policy. SessionSleuth does not download or serve a local model.

Evidence citations prove which source records the historian referenced, not
that its interpretation is correct or complete. Local transcript formats are
not stable vendor APIs, read-only sandboxing is an upstream control, and a
semantic pass is not a release, compliance, or security authorization. Use
trusted tests, CI evidence, and human approval for high-impact decisions.
