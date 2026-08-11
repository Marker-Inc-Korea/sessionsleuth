---
name: audit-agent-session
description: Recover active, superseded, and cancelled user requirements from Codex or Claude Code JSONL session artifacts, then independently verify the current Git or non-Git workspace with SessionSleuth. Use when a user asks whether an agent completed the full conversation, whether earlier requests were forgotten or buried, or for a structured post-task audit without manually rewriting the goal.
---

# Audit Agent Session

Use SessionSleuth's two-agent audit. Do not replace it with an ad hoc review in the
current context: one fresh agent reconstructs the requirement ledger and another fresh
read-only agent verifies active requirements against the workspace.

## Resolve Inputs

1. Resolve the target workspace independently from session storage. It may be Git or a
   bounded plain directory.
2. Prefer session artifact paths supplied by the user; pass them with `--source`.
3. Otherwise use `verify-current`. It exact-matches an active Codex thread or selects a
   recent session only when its recorded cwd matches the target workspace.
4. For a session started from a broader parent directory, use an exact artifact. If several
   artifacts may belong to the task, present only bounded metadata and ask the user to
   select them.
5. Never infer ownership from the globally newest artifact on a shared account. Never
   inspect unrelated users' transcripts.
6. Order multiple artifacts from the earliest relevant conversation to the latest so
   later user changes can supersede earlier requirements.

The session artifact and target workspace do not need to share a directory. Do not ask
the user to restate the goal; recovering it is the purpose of this workflow. Keep
session artifacts and private state outside the target workspace.

## Run The Audit

Confirm the installed CLI and parser compatibility:

```bash
sessionsleuth --version
sessionsleuth doctor
```

Run one bounded audit:

```bash
sessionsleuth verify-current \
  --workspace /absolute/path/to/workspace
```

When the final user message only asks this Skill to run SessionSleuth, exclude that
single meta-request so it is not treated as implementation work:

```bash
sessionsleuth verify-current --workspace /absolute/path/to/workspace \
  --exclude-last-user-message
```

If the user supplied an earlier or Claude Code artifact, pass its exact path:

```bash
sessionsleuth verify-current --source SESSION.jsonl \
  --workspace /absolute/path/to/workspace
```

For a task continued across sessions:

```bash
sessionsleuth audit-session EARLIER.jsonl LATER.jsonl \
  --workspace /absolute/path/to/workspace
```

Use `--extractor` or `--reviewer` only when the user requests a provider or automatic
selection cannot run. Do not install a model, use a local CPU model, or modify the target
workspace to make the audit pass.

For a high-risk task, use `--reviewer consensus` only when both provider CLIs are installed,
authenticated, and the user accepts the additional call. Treat disagreement as
`indeterminate`.

## Interpret Results

- Report the recovered active, superseded, and cancelled requirements separately.
- Report criterion-level review evidence and recommended actions from the receipt.
- Treat `fail` as a demonstrated gap and `indeterminate` as insufficient trust or
  evidence, not as a pass.
- Highlight reason codes such as `incomplete_session_source`,
  `ambiguous_session_goal_ledger`, and workspace mutation.
- Do not expose raw transcript text, secrets, or unrelated session metadata.
- Explain that a current-session audit covers the source SHA-256 prefix acquired at run
  time; later messages require another audit.
- A semantic `pass` is independent model evidence, not ground truth. Preserve the audit
  ID, goal ID, source hashes, workspace hashes, and receipt hashes for follow-up.

If invocation fails after extraction, surface the pending goal ID from the error so the
user can inspect it with `sessionsleuth inbox` or retry it explicitly.
