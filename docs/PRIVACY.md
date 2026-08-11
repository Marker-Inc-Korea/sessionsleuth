# Privacy And Evidence Minimization

Session artifacts can be more sensitive than the repository they describe.
SessionSleuth processes them locally and defines a raw-free public report
contract, but the resulting report is still potentially confidential.

## Data Handling

| Data | Parser/hook memory | Public report or private gate state |
|---|---:|---:|
| Raw user/assistant message | Transient | Omitted; actor and byte count retained |
| Reasoning or thinking content | Not analyzed | Omitted; marker/count may be retained |
| Tool arguments | Transient for deterministic rules | Sanitized argument keys, privacy-normalized fingerprint, and bounded redacted action preview |
| Tool result | Transient for status/rules | Status, byte count, omitted-content surrogate hash, and call correlation |
| Full JSONL source line | Not retained after acquisition record decode | Source-record SHA-256 only |
| Home/workspace path | Transient | `$HOME`, `$WORKSPACE`, redacted path, name, or locator hash depending on field |
| Source file | Read only | Base name, size, times, and SHA-256 |
| Session ID/model/version | Transient | Retained for case correlation and compatibility review |
| Native hook user prompt/final message | Prompt is hashed only when automatic session assurance is enabled; final message is not analyzed | Raw text omitted; prompt byte count and domain-separated hash retained |
| Native hook command | Transient for argv matching | Domain-separated SHA-256 only; command text omitted |
| Native hook file path | Transient for policy matching | Count and path-set SHA-256 only; path text omitted |
| Policy-audit tracked path | Transient for mapping | Workspace-bound, domain-separated SHA-256 sample by default; bounded relative path only with explicit `--show-paths` |
| Policy-replay ledger path | Read-only input or bounded private-state discovery | Omitted; raw file paths and commands remain unavailable, while ledger/workspace/session digests and structural decisions are reported |
| CI evidence artifact | Created outside private state | Repository/run/ref locators, commit and policy digests, check IDs/status, and integrity fields; no logs or commands |
| Verified CI receipt | Transient artifact verification | Artifact/proof/trust digests, issuer/provider, commit, successful check IDs, and expiry; repository/run/ref omitted |
| Native tool input/output | Transient for classification and status | Omitted from the gate ledger and receipt |
| Workspace state | Transient Git diff/untracked content or bounded non-Git filesystem content | Content-bound SHA-256, snapshot kind, and entry count |
| Review-time filesystem event | Linux inotify event bytes drained after review | Availability, event-present boolean, and watch count only; event path omitted |
| Delegation objective and criteria | Sent to the explicitly selected reviewer | Stored in private goal state for follow-up |
| Delegation workspace evidence | Bounded Git diff or non-Git path inventory included in the reviewer prompt; read-only tools can inspect files | Evidence body omitted; before/after content digests retained |
| Semantic reviewer output | Strict bounded JSON | Private summary, criterion reasons, evidence references, risks, and actions retained |
| Session-audit message text | Redacted transient input to the selected requirement extractor | Omitted; source/message IDs, line numbers, actor, timestamp, and source hashes retained as provenance |
| SessionSleuth continuation feedback | Hash-matched transient control input | Raw text omitted; digest retained so generated feedback is not restored as a user requirement |
| Extracted requirement ledger | Strict bounded model output | Private title, objective, requirement text/status/confidence, acceptance criteria, uncertainty, and source-record references retained |
| Calibration suite | Local bounded JSON | Audit path, source-artifact SHA-256, source line, human status/verdict labels, optional latency and cost; raw messages omitted |
| Multi-project dashboard | Explicitly selected private state | Workspace name and locator hash, goal title/status/summary, gate and audit status; raw path only with `--show-paths` |
| Agent-forensics ontology | Integrity-checked private goals, retained reviews, audits, gate chains/receipts, CI receipts, and current snapshot | Structural graph and content hashes by default; content only with `--include-content`, selected workspace paths only with `--show-paths`; raw transcript always omitted; legacy undigested gate receipts are excluded |
| Completion evidence case | Integrity-checked private state and explicitly selected artifact files | Full retained goal/review/audit/gate/CI documents, privacy-default ontology, snapshot digests, and copied artifacts; raw session JSONL omitted; output is always private and may contain confidential requirements |
| Compatibility sample | Bounded local session acquisition | Source base name/digest, coverage, warning and unsupported-type counts; raw path and content omitted |

## Redaction Classes

Default summaries replace likely values with type-only markers:

- private-key blocks;
- bearer tokens, JWTs, common API-token formats, and credential assignments;
- email addresses;
- Korean resident registration numbers;
- Korean mobile phone numbers;
- common home-directory path prefixes.

Markers intentionally contain no short hash of the removed value. A stable hash
of low-entropy PII can be brute-forced.

Message and tool-result `content_sha256` values hash an omitted-content surrogate
based on event type and byte count, not the raw body. Tool-call fingerprints hash
redacted normalized arguments so recognized secrets and Korean PII are removed
before fingerprinting. Source-record and whole-source hashes remain evidence
integrity values and can still support equality or guessing attacks.

## What Can Still Be Sensitive

Redaction is pattern-based. A command preview can reveal repository structure,
hostnames, database names, uncommon credential formats, customer identifiers,
or business logic. Session ID, model name, source file name, timestamps, event
shape, and equality-preserving SHA-256 values remain in the report.

Treat every report as confidential until an analyst reviews it. Do not publish
real reports as GitHub issues or test fixtures.

`sessionsleuth doctor` warns when the newest inspected session artifact is
world-readable. SessionSleuth does not change upstream agent-log permissions.
Restrict the agent home and artifact permissions under the host's operating
policy. Permission bits cannot isolate people who intentionally share the same
Unix UID; separate OS identities are required for that trust boundary.

Gate state is more minimized than the forensic report. It does not retain
redacted previews, raw session IDs, transcript paths, commands, file paths,
prompts, or outputs. Workspace and session directories use domain-separated
locator hashes. Policy check IDs and coarse risk codes remain visible to the
local user and can disclose project workflow shape.

Delegation state deliberately has a different privacy contract. Follow-up is
not useful without the objective and result, so private goal and review JSON
retain raw objective text, criteria, constraints, reviewer summaries, evidence
references, risks, and recommended actions. Files use mode `0600`, but they can
still contain source paths, business requirements, or sensitive model output.
Do not publish a delegation state directory or attach it to an issue.

Dashboard output combines delegation summaries from several projects and can
therefore reveal more organizational context than one inbox. Raw workspace paths
are omitted by default, but project names, goal titles, and reviewer summaries
remain potentially sensitive. HTML output embeds the same JSON data locally and
must be reviewed before sharing.

Session-audit state uses the same private boundary. Before extraction, recognized
credentials, email, Korean resident numbers and phone numbers, control characters,
and common home paths are replaced. The requirement extractor runs from an empty
private directory rather than the target workspace. Pattern redaction is not a
complete data-loss-prevention system: remaining business instructions are sent to
the selected provider, and the generated ledger can still contain confidential
project detail. Raw message bodies are not written to the audit receipt.

Calibration templates contain source-artifact digests and line numbers so labels
remain tied to evidence without copying message text. Those anchors can still
link cases that used the same private artifact. Keep cohort suites and reports
private unless their linkage and optional cost fields are safe to disclose.

Policy-audit JSON is local operator output rather than persistent gate state.
Its default contract does not expose the workspace locator or tracked path
text. `--show-paths` deliberately includes up to 50 raw repository-relative
fallback paths, which can reveal product structure and must be reviewed before
sharing.

Policy replay does not reverse path-set or command hashes. Reports retain only
contract digests, hashed ledger/workspace/session locators, check IDs, reason
codes, counts, and verdict deltas. This is why path and command policy changes
become `indeterminate`; exposing or guessing source values is not an available
fallback.

CI artifacts are intentionally portable and therefore less private than local
gate state. Repository, run, ref, issuer, and check names can reveal workflow
structure even though logs, commands, prompts, outputs, and source content are
omitted. Imported receipts remove repository/run/ref locators but still reveal
check IDs to the local account. HMAC keys and GitHub attestation bundles are
external trust material and are never copied into a receipt.

Completion evidence cases deliberately copy retained private evidence documents
so another process can verify their native digests without access to the state
directory. They can contain objective text, criteria, review summaries, redacted
requirements, source anchors, policy/check identifiers, and every explicitly
selected release artifact. Case directories use mode `0700` and files mode
`0600`, but permission bits do not isolate users who share the same Unix UID.
Review and minimize a case before transferring it.

When `review --evidence-case` is used, SessionSleuth verifies the private case
locally and sends the reviewer only bounded metadata: digests, verification and
binding states, record counts, current gate/CI check IDs, stale-evidence count,
and explicit artifact roles, sizes, and hashes. It does not put the case path,
manifest documents, or copied artifact bytes into the prompt. Those identifiers
can still reveal release structure and equality across runs.

## Safe Sharing Procedure

1. Generate the report into the default private-permission bundle.
2. Keep `report.json` as case evidence; review the shorter HTML or Markdown.
3. Search for organization-specific secrets and names not covered by generic
   patterns.
4. Share only the minimum derivative needed by the recipient.
5. Store HMAC keys separately from sealed report bundles.
6. Treat completion evidence cases as private state, not as public reports.

## Local And Provider-Backed Paths

The core forensic, deterministic hook-gate, policy-audit, and inbox-read paths
have no third-party runtime dependencies and make no network calls. Gate and delegation
snapshot modes use either the local `git` executable with fixed, shell-free argv
or a bounded local filesystem walk to compute a content digest. Policy audit also
uses fixed argv to enumerate bounded tracked path names without reading file
contents. Neither path executes the validation command declared by a project
policy. The explicit GitHub CI verifier invokes the separately installed `gh`
CLI with fixed arguments; it may contact GitHub unless `--bundle` is supplied.
The explicit `sessionsleuth review` command invokes the installed Codex or
Claude Code CLI and normally contacts its configured provider. That provider
may receive the objective, criteria, bounded Git or filesystem evidence, and any
workspace content inspected by read-only tools. With `--evidence-case`, it also
receives the locally verified minimized case metadata described above.
`audit-session` additionally
sends redacted session messages to a requirement-extractor invocation before a
separate review invocation. An explicitly enabled automatic `session_audit`
gate invokes the same provider-backed path from the Stop hook; it is not a
local-only operation. Their account, retention, and regional data policy remain
external to SessionSleuth.
Build tools, package installers, agent-executed checks, and CI workflows are
outside runtime analysis and may use their normal network behavior.
