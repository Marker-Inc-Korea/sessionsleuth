# Supported Formats

SessionSleuth reads newline-delimited JSON files. It identifies the adapter from
record structure rather than relying only on the path or file name.

## Compatibility Tiers

| Tier | Meaning |
|---|---|
| Supported | Covered by synthetic regression fixtures, negative tests, and a schema-only smoke test against observed local artifacts |
| Experimental | Adapter exists but has not completed the supported release gate |
| Unsupported | Input is rejected instead of guessed |

## Current Matrix

| Agent | Tier | Recognized record families | Deliberate omissions |
|---|---|---|---|
| Claude Code | Supported, adapter public beta | `assistant`, `user`, `system`, `permission-mode`, `mode`, `file-history-snapshot`, `attachment`, `queue-operation`, `ai-title`, `last-prompt`; text, thinking, tool-use, and tool-result blocks | Thinking bodies, title/prompt bodies, raw messages/results, snapshot and queue content |
| Codex CLI | Supported, adapter public beta | `session_meta`, `turn_context`, `event_msg`, `response_item`, `world_state`, `compacted`; function/custom-tool calls and results, tool/web search, patch results, messages, task/token/thread markers, reasoning markers | Reasoning and compaction bodies, base instructions, raw messages/results, world-state body |

The adapter label is public beta because these are local implementation
artifacts, not stable vendor APIs. It does not mean unsupported input is silently
accepted.

## Discovery

| Agent | Default root | Override |
|---|---|---|
| Claude Code | `~/.claude/projects` | `CLAUDE_CONFIG_DIR` |
| Codex CLI | `~/.codex/sessions` | `CODEX_HOME` |

Subagent Claude artifacts are excluded from automatic discovery unless
`--include-subagents` is supplied. Explicit paths are always analyzed as one
artifact.

## Native Hook Matrix

Gate mode consumes documented lifecycle payloads rather than reparsing a
transcript at Stop time.

| Agent | Local version checked | Events | Failure handling |
|---|---|---|---|
| Claude Code | `2.1.201` | `SessionStart`, `PostToolUse`, `PostToolUseFailure`, `Stop` | Failed tool results use the separate failure event |
| Codex CLI | `0.144.6` | `SessionStart`, `PostToolUse`, `Stop` | A shell check passes only when structured response status supports exit success |

The checked version means the executable and documented contract were inspected
on the development host. Synthetic contract and end-to-end handler tests do not
constitute vendor certification. Run `sessionsleuth status` after setup and
repeat a real advisory session after upgrading an agent.

## CI Verifier Matrix

| Evidence path | Runtime requirement | Qualified behavior |
|---|---|---|
| GitHub artifact attestation | Separately installed `gh`; network access or an explicit bundle | Fixed repository/workflow/source/ref arguments, bounded execution, strict structured-result parsing; fake-executable contract test only on the development host because `gh` was unavailable |
| GitLab or generic HMAC | External key of at least 32 bytes with mode `0600` or stricter | Native HMAC creation and verification, key-ID pinning, expiry/ref/protected-ref/policy/commit checks, and end-to-end gate test |

Provider evidence is an optional gate input, not an agent transcript format.
Requalify the GitHub path against a real attestation when the installed `gh`
version or GitHub's attestation contract changes.

## Delegation Reviewer Matrix

| Reviewer | Local version checked | Invocation boundary |
|---|---|---|
| Codex CLI | `0.144.6` | Ephemeral `exec`, ignored user config and exec rules, read-only sandbox, output schema and private final-output file |
| Claude Code | `2.1.201` | Print mode, no persistence, safe mode, `dontAsk`, `Read`/`Glob`/`Grep` only, JSON schema and explicit budget cap |

Session audit uses the same structured-output adapters in two fresh processes.
The requirement extractor receives redacted normalized messages and starts from
an empty private directory; it does not receive repository evidence. The final
reviewer receives the validated active requirement set and bounded workspace
evidence. Controlled adapter tests validate both calls, but do not measure model
accuracy on a representative conversation cohort.

Workspace evidence modes:

| Workspace | Evidence boundary |
|---|---|
| Git | HEAD or unborn state, bounded binary tracked diff, bounded untracked regular-file content and symlink targets |
| Non-Git directory | Opt-in review-only final-state digest of bounded paths, modes, directories, regular-file content, and symlink targets; no session attribution |

The adapters are qualified with controlled fake executables so authentication,
cost, rate limits, and provider availability do not enter the regression suite.
Run a real explicit review after agent upgrades. A successful invocation proves
adapter compatibility only; it does not certify semantic verdict quality or
upstream sandbox enforcement.

A retained semantic `pass` currently also requires the Linux inotify mutation
monitor. Unsupported platforms or exceeded path/watch bounds produce an
explicit `indeterminate` result rather than an endpoint-snapshot-only pass.

## Compatibility Check

```bash
sessionsleuth doctor
sessionsleuth compatibility --sample-count 5 --minimum-coverage 0.8
sessionsleuth inspect path/to/session.jsonl --agent auto
```

`doctor` checks default roots, bounded discovery, and the newest source for each
agent. It reports a hashed locator, source name, source digest, and schema match;
it does not print record content. It uses the audit acquisition profile: every
byte is hashed and every valid record is classified, while only up to 20,000
requirement-bearing records are retained from a source bounded to 512 MiB and
500,000 records. Full forensic timelines keep the stricter default bound.

`compatibility` applies the same bounded parser to up to 20 recent samples per
agent and reports minimum and mean coverage, partial inputs, parse failures, and
unsupported record-family counts. It exits with status 1 when the configured
minimum coverage is missed, any sample cannot be parsed, or `--fail-on-partial`
is selected and a warning remains. Source content and raw paths are omitted.

## Failure Semantics

- A source matching no adapter fails with `unsupported_format`.
- Equal adapter confidence fails with `ambiguous_format`.
- Forcing the wrong adapter fails with `agent_format_mismatch`.
- Malformed individual records produce warnings and a partial report rather
  than disappearing silently.
- Structurally valid but unsupported record types are counted by type, lower
  parser coverage, and make the report partial.
- Unsafe file types, changed files, and configured limits fail acquisition.

## Schema Change Process

1. Reproduce the change with a content-sanitized synthetic fixture.
2. Add parser behavior and a regression test.
3. Run schema-only smoke tests on a real artifact without committing it.
4. Scan generated reports for home paths, workspace paths, emails, and token
   patterns.
5. Update this matrix and the changelog.

Observed compatibility was last qualified on 2026-08-10. This date is not a
promise of compatibility with later upstream releases; run `doctor` after an
agent upgrade.
