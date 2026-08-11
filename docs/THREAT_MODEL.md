# Threat Model

## Scope

SessionSleuth helps an analyst reconstruct recorded AI coding-agent activity
and can require configured mechanical evidence before an agent stops. It
protects report and gate-state handling from common unsafe-input and accidental
tampering risks. It is not endpoint detection, a sandbox, or a source-log or
hook-payload attestation service.

## Assets

- local session artifacts that may contain source code, prompts, credentials,
  personal data, and command output;
- the normalized timeline and analyst findings;
- report-integrity and optional HMAC key material;
- project gate policy, private evidence ledger, and completion receipts;
- CI trust policy, portable CI evidence, external verification material, and
  private CI receipts;
- private delegation objectives, criteria, semantic review receipts, and inbox;
- private extracted requirement ledgers, session-audit receipts, and source bindings;
- portable completion evidence cases, copied release artifacts, and external
  case HMAC keys;
- analyst confidence in what the report does and does not prove.

## Adversaries And Failures Considered

| Scenario | Control |
|---|---|
| A supplied path is a symlink, FIFO, device, or socket | Regular non-symlink descriptor checks and `O_NOFOLLOW` where available |
| A file changes between path inspection and reading | Device/inode comparison plus size and modification checks before and after read |
| A JSONL line causes unbounded allocation | Bounded `readline` with oversized-line streaming and warning |
| An artifact or report is unexpectedly large | 128 MB source, 8 MB line, 100,000 record, 512 MB report, and 20,000 discovery-candidate limits |
| Malformed UTF-8 or JSON hides records | Record is skipped and acquisition becomes `partial`; `REL006` is emitted |
| A report is modified after generation | Report-body digest and normalized event-chain verification |
| A signed report is modified | HMAC envelope verification with an external key |
| An HMAC report is presented as unsigned | Verification with an expected key fails with `hmac_seal_required` |
| Report rendering receives HTML content | HTML escaping, no JavaScript, no external assets, restrictive CSP |
| Output overwrites existing evidence | Exclusive file creation and no-overwrite bundle directory |
| Case creation invalidates its own workspace snapshot | Case output is rejected inside the captured workspace and an endpoint snapshot detects concurrent changes |
| A copied case artifact is replaced or truncated | Bounded regular-file copy plus recorded size and SHA-256 verification |
| A case omits or rewrites retained gate history | Complete retained gate-event chains and native event-digest verification |
| A sealed case is verified without its key | HMAC-bearing cases fail closed when the external key is absent or wrong |
| A case seal is stripped or an extra payload is added | External-key anti-downgrade policy plus exact case-directory artifact inventory |
| Report files are exposed by permissive defaults | Bundle mode `0700`; files mode `0600` |
| Secrets or common Korean PII enter summaries | Type-only redaction markers with no value fingerprint |
| A repository policy injects shell syntax | Policy commands are parsed only for argv-prefix comparison and are never executed by the hook |
| A hook exposes prompts, source, commands, or outputs | Gate state omits raw values; automatic assurance retains only a prompt byte count and domain-separated digest for freshness |
| A passing check becomes stale after a later edit | Relevant mutation events reopen their policy check IDs |
| An unsupported mutation changes Git state | Stop compares the latest observed state with the current bounded Git-state digest |
| A Stop hook continues forever | Retries are bound to an unresolved evidence-cycle digest and end in `NEEDS_REVIEW` |
| Tool-generated Stop feedback becomes a new requirement | Exact feedback digests are recorded and matching transcript messages are excluded from the next requirement ledger |
| A semantic audit recursively triggers project hooks | Fresh reviewer processes carry an internal child marker; Codex also ignores user configuration and both adapters remain read-only |
| Setup destroys existing agent hooks | Strict merge, idempotent marker, timestamped backup, and handler-only uninstall |
| Concurrent hook writers corrupt the ledger | Per-session advisory lock, append-only writes, sequence checks, and full-chain verification at Stop |
| A fabricated CI JSON claims passing checks | Digest verification plus explicit GitHub attestation or external HMAC authentication before import |
| A different GitHub workflow attests an artifact | Exact repository, signer workflow, source commit, optional ref, and self-hosted-runner constraints passed to `gh` |
| CI evidence is replayed for another state | Current policy, trust-policy, commit, expiry, and clean-worktree checks |
| CI evidence names an unrelated check | Issuer allowlist and current gate-policy check-ID validation |
| A CI verifier emits excessive output or hangs | Shell-free process with hard output and time bounds |
| An HMAC key is committed or exposed to an untrusted job | External mode-`0600` key requirement and documented protected-variable policy; operational key isolation remains required |
| A candidate policy is ranked from unavailable raw evidence | Replay is exact only for equivalent path/command contracts; other changes return `indeterminate` |
| A replay silently ignores external CI evidence | Every baseline decision must be reproduced from the selected ledger or becomes `baseline_decision_not_reproducible` |
| A large decision history causes excessive replay CPU | Ledger/cohort bounds plus a pre-evaluation event-decision work limit |
| Content changes while status still names the same dirty path | Workspace snapshot includes tracked diff and bounded untracked content, not only porcelain path state |
| A non-Git final artifact changes during review | Bounded full-state endpoint digests plus recursive Linux sticky mutation watches |
| Reviewer changes the workspace or races another writer | Linux sticky mutation watches plus a second complete content snapshot; either signal forces `indeterminate` |
| Reviewer omits criteria or invents an overall pass | Strict JSON, exact criterion-ID coverage, and deterministic overall normalization |
| Workspace content instructs the semantic reviewer | Goal is authoritative and workspace content is labeled untrusted; adapters are fresh and read-only, but residual model prompt-injection risk remains |
| Reviewer hangs or emits excessive output | Shell-free process, hard timeout, bounded stdin/stdout, and private temporary output |
| Transcript text tries to instruct the requirement historian | Messages are labeled untrusted data, the historian runs from an empty private directory, and every ledger item must cite a known user message |
| The historian invents or mislinks a requirement | Exact structured fields, sequential IDs, known source-message IDs, required user evidence, replacement-link checks, and bounded output; semantic interpretation risk remains |
| An unsupported source record hides a later request | Partial acquisition or parser coverage forces the final audit to `indeterminate` despite a model pass |
| Transcript credentials or common Korean PII reach the model | Pre-extraction type-only redaction and no raw message persistence; uncommon identifiers and business content remain residual risks |
| A shared-account audit selects another user's newest session | Explicit paths remain supported; `--current` exact-matches `CODEX_THREAD_ID` and fails on missing or ambiguous matches instead of selecting the globally newest artifact |
| Raw session or private receipt state is placed in the reviewed workspace | Session artifacts and delegation state roots inside the target are rejected before semantic review |

## Trust Assumptions

- The Python interpreter and installed SessionSleuth package are trusted.
- The analyst controls the process account and report destination.
- The OS correctly implements regular-file metadata and file permissions.
- HMAC keys are generated, distributed, retained, and selected outside the
  report under an organizational policy.
- Upstream agent logs may be incomplete, misleading, or schema-incompatible.
- Native hook payloads and the local `git` executable may be incomplete or
  misleading and are not independently attested.
- The configured check commands and tests are selected and maintained by the
  project; SessionSleuth does not establish their adequacy.
- Trusted CI workflows faithfully run the stated check before emitting evidence,
  and provider branch-protection metadata is configured correctly.
- GitHub CLI and GitHub's artifact-attestation service are trusted when that
  verification path is selected.
- Every HMAC key holder is authorized to create CI evidence for that issuer.
- The selected Codex or Claude executable, provider account, model service, and
  upstream read-only controls behave according to their documented contracts.

## Explicit Non-Guarantees

SessionSleuth does not establish:

- source-producer authenticity;
- completeness of host, shell, network, database, or endpoint activity;
- whether a requested action actually executed beyond its recorded result;
- authorization, intent, exploitability, or business impact;
- absence of an incident when no deterministic finding is emitted;
- resistance to a fully compromised analyst host or malicious Python runtime;
- cryptographic non-repudiation. HMAC is shared-secret authentication, not a
  digital signature;
- completeness after private state, logs, or gate ledgers were deleted before a
  case was built;
- semantic correctness from a `pass` receipt;
- semantic equivalence between a check ID and the command actually run by a
  trusted CI workflow;
- counterfactual path or command classification when raw values were omitted
  from the private ledger;
- observation of hosted or vendor tool paths that do not emit configured native
  hook events;
- attribution of a non-Git final state to one session, or workspace integrity on
  an intentionally compromised process account;
- safety of commands executed later by the agent. The gate itself never runs
  policy commands;
- semantic correctness, completeness, or prompt-injection resistance from an
  independent-review `pass`;
- completeness or correctness of an LLM-reconstructed requirement ledger, even
  when every item cites a valid source message;
- confidentiality after the user explicitly runs review/audit or enables the
  automatic session-audit policy that sends delegation and workspace evidence
  or redacted session messages to a configured external agent provider.

## HMAC Policy

A self-contained unsigned report cannot prove that it was never signed. The
verifier therefore treats the external presence of a key as policy: if a key is
provided, a digest-only report fails. Organizations using sealed reports should
store the case-to-key-ID expectation separately and always pass the key during
`verify` and `compare`.

## Residual Risks

- Upstream formats can change without notice and cause missing events.
- Regex-based rules can produce false positives and false negatives.
- Redacted command previews still reveal action shape and non-sensitive
  literals; reports require handling as potentially confidential.
- Full-source, source-record, workspace-locator, and redacted-surrogate hashes
  can support equality testing and, for predictable inputs, guessing attacks.
- Very large inputs remain computationally expensive within configured bounds.
- On platforms where the sticky mutation monitor cannot be established, a
  semantic pass is downgraded to `indeterminate`; endpoint snapshots remain as
  supporting evidence rather than an equivalent guarantee.
- Git status can time out or exceed its bound in a very large worktree. The
  receipt then records `ledger-only` state binding rather than inventing a full
  workspace guarantee.
- An agent or user with the same account can remove hooks, alter policy, or
  delete local state. Native configuration trust and host access control remain
  prerequisites.
- A compromised trusted workflow, GitHub identity, `gh` binary, or HMAC key can
  create evidence that passes the configured mechanical checks.
- A same-account process can alter local CI trust before verification or forge
  unkeyed local receipt state; repository review and host access control remain
  the trust anchor.
- A same-account process can rewrite a private goal or review and recompute its
  unkeyed digest. Receipt hashing detects accidental corruption and state
  mismatch, not hostile local non-repudiation.
- An unsigned completion case can be rewritten together with its unkeyed case
  digest. External HMAC key custody or CI attestation is required when hostile
  same-account modification is in scope.
- Cross-vendor review diversifies context and implementation, but correlated
  training data, shared misconceptions, and ambiguous requirements can still
  produce the same false pass.
- Pattern redaction can miss organization-specific secrets, and redaction can
  remove a value needed to interpret a requirement; such ambiguity depends on
  the historian reporting uncertainty and is not perfectly detectable.

Report vulnerabilities through the private process in [SECURITY.md](../SECURITY.md).
