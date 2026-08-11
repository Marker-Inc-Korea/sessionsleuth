# Architecture

SessionSleuth has two local deterministic paths and one semantic review path.
Forensic mode consumes an existing agent artifact after or during a session.
Session audit can recover the effective goal history from those artifacts and
hand active requirements to independent review. Optional gate mode uses native
lifecycle hooks to decide whether recorded completion evidence is fresh enough
to let the agent stop. The semantic path can be invoked explicitly or, after
opt-in policy configuration, automatically at Stop. Delegation review launches
a fresh read-only agent context to assess explicit goal criteria.

```mermaid
flowchart TB
    A[Local JSONL artifact] --> B[Bounded acquisition]
    B --> C[Transcript adapter]
    C --> D[Normalized event chain]
    D --> E[Deterministic rules]
    E --> F[Forensic report v1]
    F --> G[JSON / Markdown / HTML]
    F --> H[Verify / Compare]

    I[Native lifecycle payload] --> J[Hook adapter]
    J --> K[Private evidence chain]
    K --> L[Policy and Git-state evaluator]
    O[Attested or HMAC CI artifact] --> P[Trusted CI receipt]
    P --> L
    L --> M[Gate receipt]
    L -->|missing fresh evidence| N[Bounded Stop continuation]

    Q[Private delegation goal] --> R[Bounded Git or filesystem evidence]
    R --> S[Fresh read-only Codex or Claude reviewer]
    S --> T[Criterion verdicts]
    T --> U[Post-review content snapshot]
    U --> V[Private review receipt and inbox]

    W[Ordered session artifacts] --> X[Redacted message evidence]
    X --> Y[Fresh isolated requirement historian]
    Y --> Z[Validated active / superseded / cancelled ledger]
    Z --> Q
    V --> AA[Private session-audit receipt]
    AA --> AB{Automatic assurance policy}
    AB -->|pass| M
    AB -->|fail or indeterminate| N
    N -->|bounded retry exhausted| AC[Human exception review]
```

## Design Constraints

1. **Post-session mode stays zero-instrumentation.** Collection starts from logs
   already written by Claude Code or Codex CLI. Gate instrumentation is optional
   and installed explicitly through native hook configuration.
2. **No default model dependency.** Parsing, analysis, the deterministic gate,
   policy, and inbox reads are local. Explicit `review` and `audit-session`
   commands invoke installed agent CLIs. An automatic session audit does so only
   when the project policy explicitly enables it. Session audit may send redacted
   messages, goal text, and workspace evidence to configured providers.
3. **Raw-free public contract.** Parsers may hold source values transiently for
   rules, but normalized public events retain hashes, byte counts, status,
   redacted summaries, and structured metadata only.
4. **Evidence before verdict.** Every finding points to normalized event IDs and
   states whether its basis is a fact or an inference.
5. **No composite score.** Metrics and rule-count deltas remain inspectable.
6. **Fail closed at unsafe file boundaries.** Symlinks and non-regular files are
   rejected; reads are bounded and checked for concurrent changes.
7. **No implicit project execution.** Policies identify expected commands, but
   the hook never executes them. Successful evidence must arrive through a native
   tool-result event.
8. **No infinite correction loop.** Repeated mechanical or semantic blocks are
   keyed to one unresolved evidence cycle and end in an explicit manual-review
   receipt.
9. **Semantic uncertainty stays visible.** A reviewer returns criterion-level
   pass, fail, or indeterminate. Its verdict cannot replace mechanical evidence
   and is never labeled ground truth.
10. **Review is state-bound.** Tracked diff and bounded untracked content are
    hashed before and after review; concurrent change downgrades the result to
    indeterminate.
11. **Requirement semantics come from a fresh model.** Deterministic code checks
    source citations, bounds, status links, snapshots, and aggregation; it does
    not claim to infer user intent with string rules.

## Components

| Module | Responsibility |
|---|---|
| `acquisition.py` | Bounded descriptor-based JSONL acquisition, source hashing, malformed-record warnings |
| `parsers/` | Agent-specific recognition and conversion into normalized events |
| `models.py` | Immutable internal and public report contracts |
| `privacy.py` | Secret, Korean PII, email, control-character, home-path, and preview handling |
| `integrity.py` | Event chaining, report digest, optional HMAC envelope, verification |
| `analysis.py` | Deterministic security and reliability rules |
| `reporting.py` | JSON, Markdown, text, and standalone HTML rendering |
| `discovery.py` | Bounded default-root discovery for recent artifacts |
| `comparison.py` | Integrity-checked metric and rule deltas |
| `contracts.py` | Bundled JSON Schema access |
| `gate_policy.py` | Strict JSON policy loading, path requirements, and argv-prefix check matching |
| `policy_audit.py` | Bounded Git path inventory and policy-mapping coverage report |
| `policy_replay.py` | Counterfactual gate decisions with baseline calibration and explicit indeterminate outcomes |
| `ci_trust.py` | Strict repository-owned allowlist for external CI issuers |
| `ci_evidence.py` | Raw-free CI artifact creation, bounded verification, and private receipts |
| `gate_state.py` | Content-bound Git and opt-in filesystem snapshots, private hash-chained ledger, bounded retries, and receipts |
| `hooks.py` | Claude Code and Codex lifecycle normalization, subagent evidence, deterministic gate evaluation, and optional Stop-time session assurance |
| `installer.py` | Idempotent settings merge, backup, status, and handler-only removal |
| `process.py` | Shell-free subprocess execution with hard output and time bounds |
| `mutation_monitor.py` | Linux sticky review-time mutation observation without retaining event paths |
| `reviewers.py` | Fresh Codex and Claude Code read-only adapters plus strict structured-output validation |
| `delegation.py` | Private goal contracts, exact-state semantic review receipts, and follow-up inbox |
| `session_goals.py` | Redacted session requirement ledgers, provenance validation, two-agent audit orchestration, and audit receipts |

## Normalized Event Contract

Each event contains:

- sequence and original source line;
- timestamp when the source provides one;
- actor, kind, action name, and recorded status;
- a content-minimized summary and content byte count;
- SHA-256 of a privacy-normalized content surrogate and the source JSONL record;
- SHA-256 of the public normalized event and its chain link;
- allowlisted metadata useful for review.

The session contract also reports valid source records, records recognized by
the selected adapter, parser coverage, and counts for unsupported record types.
`complete` requires both warning-free acquisition and no unsupported valid
record family.

The JSON Schema is available with `sessionsleuth schema event`. The full source
line, message body, reasoning body, tool result, and private parser fields are
not part of this contract.

## Integrity Model

The source file is SHA-256 hashed during acquisition. Every normalized public
event is canonicalized with sorted-key JSON, domain-separated, and linked to the
previous event hash. The report body is independently canonicalized and hashed.

An optional HMAC seal authenticates an envelope containing the report-body
digest, source digest, chain head, algorithm, and key ID. The verification key
is external state. Supplying a key while verifying enforces an HMAC-required
policy and detects an unsigned downgrade.

These controls detect modification relative to trusted digest or key material.
They do not prove that the original agent or host produced truthful logs.

## Gate Integrity Model

Gate events use a separate private chain. Each entry records only structural
evidence: mutation and validation flags, status, policy check IDs, domain-
separated hashes, Git-state digest, and coarse security observation codes. Stop
evaluation verifies the complete chain before issuing a receipt.

A successful validation is ordered after the relevant mutation and linked to
the current policy. A later relevant mutation reopens its required checks. The
receipt binds the verdict to the policy digest, ledger head, workspace locator
digest, agent-session locator digest, and current Git HEAD plus tracked-diff and
bounded-untracked-content digest. Document-only policy exemptions are
represented in the ledger so they do not invalidate unrelated mechanical
evidence.

Gate receipts provide internal integrity and freshness semantics. Native hook
payloads and Git output remain trusted local inputs; they are not independently
attested.

Delegation review uses bounded content binding: HEAD, tracked binary diff, and
bounded untracked content for Git, or a final-state path, mode, regular-file,
directory, and symlink digest for non-Git folders. The semantic reviewer
receives a smaller textual evidence pack and can inspect the workspace with
read-only tools. Linux inotify events make any
observed write, attribute, create, delete, or move sticky across the review, and
a second snapshot catches endpoint changes. These controls do not establish
source-producer authenticity or model correctness.

External CI uses a separate trust policy and receipt chain. GitHub artifact
attestations are verified against exact repository, workflow, source digest,
and optional ref constraints. The HMAC path authenticates artifact contents
with externally managed shared key material. Either receipt is eligible only
for the same current gate policy and clean commit; it supplements rather than
rewrites the local event ledger.

Completion evidence cases add a portable envelope over these existing trust
paths. The case binds one current workspace snapshot to the ontology, retained
goal/review/audit/gate/CI documents, complete retained gate chains, and copied
release artifacts. Native document digests remain independently checked inside
the case. The optional HMAC seal uses external key material; without that key,
a local digest provides integrity but not hostile-writer authenticity.

The ontology now retains event order for standalone reviews and gate decisions.
Snapshot mismatch creates explicit `invalidated_by` relationships and stale
states. Re-verification planning follows recorded assessment relationships and
check IDs; it does not infer semantic dependencies from unstructured paths.

## Adding An Adapter

An adapter implements `SessionParser`:

1. `confidence()` recognizes source record families without relying on a file
   name alone.
2. `parse()` emits normalized events and omits reasoning content.
3. Tool calls and results use stable call IDs for correlation.
4. Public summaries pass through privacy helpers.
5. Fixtures cover valid, malformed, mirrored, repeated, and unknown records.
6. `doctor` compatibility behavior and `SUPPORTED_FORMATS.md` are updated.

An adapter is not considered supported from one happy-path fixture alone. It
needs a synthetic regression fixture and a schema-only smoke test against a
real local artifact with leak scanning.
