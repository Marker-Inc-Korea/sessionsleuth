---
name: assure-agent-completion
description: Independently verify that a Codex or Claude Code task satisfies the user's active requirements, then return failed criteria for bounded repair without making the user supervise every subagent. Use when a user asks to verify work before declaring completion, prevent long-session requirements from being forgotten, add an automatic completion gate to a project, or re-check an agent task after fixes.
---

# Assure Agent Completion

Use SessionSleuth as an independent completion-assurance layer. Keep the working
agent, requirement extractor, and read-only reviewer separate. Do not substitute a
self-review in the current context for independent evidence.

## Choose The Assurance Path

1. Use a one-off session audit when the user wants to verify an existing task without
   changing project configuration.
2. Use the project completion gate when the user explicitly wants future Codex or
   Claude Code tasks checked automatically at completion.
3. Use a goal-ID re-review after a failed audit when the requirements are already
   recovered. Do not re-extract the full session merely to hide a failed criterion.

Keep session state outside the reviewed workspace. Treat a Git repository and a
bounded plain directory as valid workspaces. Never select the globally newest session
artifact on a shared account; use the exact current session ID or an exact path tied to
the task.

## Run Mechanical Checks First

Discover and run the project's relevant tests, linters, type checks, policy checks, and
build commands before semantic review. Follow repository instructions and shared
compute policies. Do not install a local model, move work onto CPU, or weaken a test to
make the gate pass.

If the mechanical evidence is missing or stale, fix that evidence first. Do not spend a
provider-backed review call on a state that already fails deterministic checks.

## Run A One-Off Audit

For the normal current or recent workspace session:

```bash
sessionsleuth verify-current \
  --workspace /absolute/path/to/workspace
```

For an earlier Codex session or a Claude Code session, pass the exact artifact path:

```bash
sessionsleuth verify-current --source /absolute/path/to/session.jsonl \
  --workspace /absolute/path/to/workspace
```

On `pass`, report criterion-level evidence and the covered source/workspace hashes. On
`fail`, apply only fixes that are within the active user requirements, rerun mechanical
checks, and re-review the emitted goal ID:

```bash
sessionsleuth review --goal-id GOAL_ID
```

Limit autonomous repair to two cycles unless a stricter project policy applies. Stop
and surface an exception on `indeterminate`, conflicting requirements, risky or
irreversible work, authentication failure, repeated timeout, or an exhausted retry
budget.

## Configure Automatic Assurance

Start with advisory mode so the team can measure false blocks and provider cost:

```bash
sessionsleuth setup --agent auto --scope project \
  --mode advisory --session-audit advisory --session-max-retries 2
```

Use `--session-reviewer consensus` only for high-risk work where both providers are
available and the user accepts a third provider-backed call. Reviewer disagreement is
an exception for human follow-up, never an automatic pass.

Move both gate modes to `enforce` only after the project checks and session matching
have been qualified. In enforce mode, the Stop hook performs this sequence:

1. Require fresh deterministic evidence.
2. Recover active, superseded, and cancelled requirements in a fresh context.
3. Review the current workspace with a separate read-only agent.
4. Allow completion on supported evidence.
5. Return failed criteria and bounded actions to the working agent on failure.
6. Escalate only an unresolved, ambiguous, or exhausted case to the user.

Do not silently enable provider-backed session auditing. Explain that it can invoke two
fresh Codex or Claude Code processes and send redacted task context to the configured
provider. Leave `session_audit` off when the user wants local, deterministic gating
only.

## Preserve Evidence Integrity

- Treat `pass` as independent model evidence, not ground truth.
- Treat `fail` as a demonstrated gap and `indeterminate` as insufficient evidence.
- Never persist raw prompt text in the gate ledger; retain bounded digests and receipts.
- Exclude SessionSleuth's own continuation feedback from recovered user requirements.
- Refuse to pass when the workspace changes during review.
- Do not expose unrelated transcript content, secrets, or other users' session metadata.
- Preserve audit IDs, goal IDs, source hashes, workspace hashes, and receipt hashes for
  follow-up.
