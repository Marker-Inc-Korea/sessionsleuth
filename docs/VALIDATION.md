# Validation And Confidence

SessionSleuth separates software release confidence from forensic conclusion
confidence. Passing the test suite supports implementation correctness; it does
not turn heuristic findings into externally validated ground truth.

## Release Evidence

The release gate covers:

- deterministic Claude Code and Codex synthetic fixtures;
- parser recognition, call/result correlation, mirrored-message handling, and
  repeated-message preservation;
- malformed UTF-8/JSON, oversized lines, record limits, unsafe files, and
  partial-acquisition semantics;
- raw-content omission and secret/Korean-PII redaction;
- event-chain, report-body, source-digest, HMAC, downgrade-policy, and mutation
  verification;
- no-overwrite and private output permissions;
- standalone escaped HTML, Markdown timeline, JSON contracts, comparison, and
  CLI exit behavior;
- JSON Schema validation for reports, events, and comparisons;
- strict gate-policy, policy-audit, and gate-receipt JSON Schema validation;
- strict CI trust, evidence, verification-receipt, and status JSON Schema
  validation;
- Git-tracked policy coverage classification, raw-path opt-in, repository
  bounds, non-Git failure, and CI fallback exit behavior;
- identity, advisory-mode, and retry-limit policy replay; path/command-change
  indeterminacy; baseline calibration; automatic cohort discovery; unsafe
  ledger rejection; external-CI non-reproduction; and replay workload bounds;
- Claude Code and Codex native hook payload contracts, including their
  different failed-tool event semantics;
- no-test, failed-test, fresh-pass, pass-then-edit, document-only, unobserved
  state change, non-Git, and bounded-retry gate sequences;
- state-bound validation receipts, policy-change handling, chain tamper
  detection, and raw hook-content omission;
- HMAC CI evidence creation/import, wrong-key, tamper, expiry, unsafe-file,
  issuer/repository/check/ref/protected-ref, policy, commit, and clean-worktree
  rejection paths;
- GitHub verifier command construction with exact repository, signer workflow,
  source digest/ref, self-hosted-runner policy, bounded output, and structured
  result requirements using a controlled fake `gh` executable;
- content-bound Git snapshots that distinguish successive edits to one already
  dirty path and include bounded untracked regular-file and symlink content;
- opt-in non-Git final-state snapshots covering regular-file content, empty
  directories, symlink targets, unsupported special files, and size bounds;
- private delegation-goal creation, digest verification, schema validation,
  pending state, and follow-up inbox classification;
- two-process session audit over a separate non-Git workspace, including
  superseded-to-active requirement links, source-message provenance, active
  criterion mapping, private persistence, CLI output, and JSON Schema validation;
- exact `CODEX_THREAD_ID` current-session selection, missing/ambiguous selection
  failures, and no fallback to globally newest shared-account artifacts;
- audit-profile acquisition that hashes and classifies all valid source records
  while retaining a bounded requirement-bearing subset, with full-coverage
  accounting for filtered tool records;
- current Codex custom-tool, tool-search, web-search, patch, compaction, and
  thread event families, plus rejection of response-item environment envelopes
  as human requests when authoritative user events are available;
- pre-extraction secret and Korean-phone redaction, invalid requirement evidence
  rejection before goal creation, and forced indeterminate when an otherwise
  passing model receives a partially parsed source;
- empty-directory requirement extraction and extraction-phase endpoint plus
  sticky mutation observation;
- fake Codex and Claude reviewer executables covering fixed invocation,
  structured-output extraction, exact criterion coverage, and CLI exit behavior;
- forced downgrade from model `pass` to `indeterminate` when a reviewer process
  changes the workspace before the second content snapshot;
- Linux sticky mutation monitoring that also downgrades a model pass when a
  tracked or non-Git file is changed and restored before the endpoint snapshot;
- existing-hook preservation, idempotent setup, timestamped backup, dry run,
  handler-only uninstall, and retained policy/state;
- strict type checking, linting, package build, installed-wheel smoke tests,
  public-hygiene scan, SBOM generation, and artifact checksums;
- deterministic agent-forensics graph construction, default content/path
  omission, supersession confidence, open-requirement queries, graph and gate
  receipt digest tamper rejection, legacy receipt exclusion, symlink rejection,
  and installed-wheel ontology CLI execution;
- complete retained standalone-review and gate-event history, temporal ordering,
  current snapshot invalidation, stale requirement propagation, CI receipt
  projection, and deterministic re-verification planning;
- portable completion evidence case schemas, current workspace endpoint binding,
  embedded native record digests, complete gate-chain verification, copied
  artifact size/hash checks, HMAC fail-closed behavior, tamper detection, and
  end-to-end CLI operation;
- schema-only smoke tests against locally observed Claude Code and Codex
  artifacts without committing or printing their content.

`doctor` uses the bounded audit profile rather than constructing a complete
forensic timeline. A source beyond that profile's 512 MiB or 500,000-record
limits remains a warning, not a parser failure. It does not bypass those bounds.

Native hook compatibility is a separate release dimension from transcript
parsing. Contract fixtures verify deterministic normalization. Before a hook
adapter is promoted beyond public beta, the release checklist also requires
interactive Stop continuation tests against the documented Claude Code and
Codex versions without committing real payloads.

## Rule Confidence Model

Each finding has two independent labels:

| Field | Meaning |
|---|---|
| `basis=fact` | The cited record contains the stated pattern or structural condition |
| `basis=inference` | Multiple recorded observations are related for analyst review |
| `confidence=certain` | Deterministic structural condition with no interpretive step |
| `confidence=high` | Strong pattern match with known contextual exceptions |
| `confidence=medium` | Sequence or semantic relation can have plausible benign explanations |
| `confidence=low` | Reserved for weak evidence; no initial rule uses it |

Severity describes the review priority of the matched condition, not confirmed
incident impact.

## Current Evidence Gaps

The initial release does not claim:

- a statistically representative corpus of agent incidents;
- independently labeled precision, recall, or inter-rater agreement;
- vendor certification of private local-log schemas;
- causal proof for exfiltration, prompt injection, or unsupported claims;
- endpoint-level completeness;
- independent evidence that a configured test suite is adequate;
- statistically measured nuisance-block and missed-block rates from a broad
  external developer cohort;
- vendor certification of native hook behavior;
- proof that an explicit path mapping selects a sufficient or semantically
  relevant test suite;
- live cryptographic qualification of GitHub artifact verification on the
  development host; `gh` was unavailable, so the release test covers the fixed
  invocation and parser contract rather than claiming a successful live verify;
- protection against a compromised trusted CI workflow or HMAC key holder;
- predictive evidence that a candidate path/command policy is adequate;
- an exact replay when external receipts or intentionally omitted raw values are
  required; those cases are reported as `indeterminate`;
- independently labeled semantic-review false-pass, false-fail, disagreement,
  latency, cost, or developer follow-up-capture rates;
- provider certification that read-only reviewer controls prevent every write
  path or repository prompt injection;
- proof that cross-vendor review errors are statistically independent;
- live-account Codex and Claude review qualification in CI; regression tests use
  controlled fake executables, while local real-account runs remain explicit
  dogfood rather than deterministic CI evidence;
- independently labeled requirement-recovery recall, supersession accuracy,
  ambiguity calibration, or multi-session ordering accuracy on a representative
  real developer cohort.

One local 2026-08-09 dogfood run used a fresh Codex reviewer on this feature.
The first review failed the change-then-restore criterion, which led to the
sticky mutation monitor and regression test; the second review passed all four
criteria with an unchanged endpoint and an available, quiet monitor. This is a
useful defect-discovery example, not a representative accuracy estimate. A
Claude invocation was not authenticated on the host, so cross-vendor live
qualification remains open.

On 2026-08-10, a sanitized four-message audit-session scenario was run through
the real authenticated Codex CLI rather than the fake regression adapter. The
first historian/reviewer run recovered ten active requirements; the reviewer
found direct evidence for nine and correctly left the full release-validation
requirement indeterminate because no gate receipt or trustworthy execution
record was bound to the workspace. That run also exposed over-classification of
missing design detail as material ambiguity. After separating material from
non-material uncertainty, forwarding material items to the semantic reviewer,
and tightening the historian contract, a final live historian run produced nine
grouped high-confidence requirements, three non-material uncertainties, and no
material uncertainty. This is one prompt-calibration case, not a recall or
accuracy estimate.

The 0.7.0 qualification also parsed one active 197 MiB Codex 0.144.6 artifact
containing 132,544 valid records. Audit-profile acquisition completed in 2.7
seconds at approximately 63 MiB maximum RSS and classified every valid record
into a supported family. Twenty-six malformed JSON source lines remained
visible, so the trace correctly stayed partial despite 100% coverage of valid
records. The bounded message selector retained 164 user messages and 311 nearby
assistant-context messages in a 627,099-byte extraction prompt.

The 0.9.0 local qualification passed 165 tests together with Ruff and strict
mypy. Added coverage includes workspace-bound session selection, independent
calibration-label enforcement and metric aggregation, cross-vendor disagreement,
multi-project dashboard aggregation, multi-sample parser compatibility, and all
new bundled schemas. No local model or GPU was used by this regression run.

The 0.10.0 local qualification passed 172 tests together with Ruff, strict mypy,
public-hygiene and version checks, isolated sdist/wheel builds, wheel-content
inspection, and an installed-wheel ontology query. A privacy-default graph was
also built twice from retained local dogfood state: both builds produced the
same graph digest, the ontology and query outputs matched their bundled schemas,
and exact checks confirmed that the selected workspace path and known raw
session ID were absent. The graph contained 108 nodes, 134 edges, and three open
requirements. These counts describe one local state snapshot and are not an
accuracy benchmark.

The first fresh Codex review of the ontology found that legacy gate receipts had
only bounded schema checks and no independent receipt digest. New receipts now
carry a canonical digest, a present invalid digest fails closed, and undigested
legacy receipts are excluded from ontology evidence while remaining readable by
status views. Regression tests cover generated-receipt schema validation,
tampering, verified ontology inclusion, and legacy exclusion. This is another
defect-discovery example, not evidence that the semantic reviewer is always
correct.

A follow-up review then found that the state-bound gate evidence exposed only a
successful validation count, not the IDs of checks that succeeded. The receipt
and delegation-review confidence contracts now preserve sorted successful check
IDs, with regression coverage for the configured `python-tests` scope. The
receipt digest detects accidental or uncoordinated mutation; it is not a
signature and does not authenticate state against an attacker who can rewrite
the receipt and recompute its digest.

The calibration command is infrastructure for collecting representative
accuracy evidence; the repository still has no independently labelled real-user
cohort. Passing unit tests establish deterministic scorer and adapter behavior,
not semantic accuracy, false-pass performance, or autonomous release fitness.

The 0.11.0 local regression qualification passed 183 tests. Added cases cover
portable evidence manifests, external-key HMAC verification, copied artifact
tampering, live workspace mismatch, full retained gate chains, standalone
review history, stale propagation, re-verification planning, minimized case
metadata in reviewer prompts, current gate check scope, and rejection of a stale
case before goal creation. This validates the deterministic contracts, not the
semantic adequacy of a review or test suite. Distribution and installed-wheel
qualification are recorded separately after the release artifacts are built.

The 0.11.0 final local distribution qualification also passed Ruff, strict mypy,
version consistency, public-hygiene scanning over 139 files, source compilation,
isolated sdist/wheel builds, a 71-entry wheel-content contract, and installation
into a fresh virtual environment. The installed wheel built and verified an
HMAC-sealed case containing the wheel, sdist, SBOM, release manifest, and
checksums; all nine applicable integrity, inventory, seal, and live-workspace
checks passed.

A fresh authenticated Codex reviewer then consumed only the verified case
summary and passed all five implementation criteria with an unchanged workspace
and an available mutation monitor. Its read-only environment could not execute
pytest because no writable temporary directory was available, so it explicitly
based the verdict on implementation and test-source evidence. The separately
executed 183-test run is deterministic operator evidence, not proof supplied by
the LLM or by the artifact labels. This dogfood result demonstrates adapter and
evidence-flow operability, not semantic-review accuracy.

The 0.12.0 local qualification passed 204 tests together with Ruff, strict
mypy, version consistency, and public-hygiene scanning over 150 files. The
Requirement-to-Proof suite covers schema validation, exact source-audit lineage,
active-requirement omission and rewrite rejection, path traversal, symlink,
parent-replacement race and unavailable-monitor handling, explicit policy-check
execution, CLI exit codes, recomputed-digest rejection for malformed receipts,
and a four-case public deterministic smoke cohort.
An isolated source and wheel build passed the 76-entry wheel contract; the
rebuilt source distribution also contains the benchmark script and its JSON
cohort. A fresh wheel installation reported version 0.12.0 and ran
`sessionsleuth demo` successfully. These checks validate deterministic
contracts and packaging, not proof-mapping sufficiency or LLM
requirement-recovery accuracy.

The 0.13.0 qualification adds independent Agent Permission Profiler artifact
verification. The full 208-test regression suite passed with Ruff, strict mypy,
version consistency, source compilation, and public-hygiene scanning over 154
files. The isolated 78-entry wheel contract passed, and a fresh no-dependency
installation reported 0.13.0, exposed the new schema, and generated a real
content-minimized Codex cohort receipt. That receipt verified policy, workspace,
and replay binding at 0.884615 deterministic coverage with 69 blocked and 30
indeterminate occurrences while retaining `authorization_ready=false`. This
establishes cross-tool evidence-flow operability; it does not qualify the policy
for automatic enforcement.

The 0.8.0 local qualification passed 153 tests together with Ruff, mypy,
public-hygiene scanning, sdist and wheel builds, an installed-wheel CLI smoke
test, and the wheel-content check. A fresh Codex dogfood review first returned
`fail` because the supplied completion criteria incorrectly required a private
weekly report inside the public repository. After correcting that scope, a
second review passed five implementation criteria and left executable test
coverage `indeterminate` because its read-only sandbox had no usable temporary
directory and the workspace had no gate receipt. Connecting the repository's
own advisory gate then exposed that a low-priority `nice` wrapper was not
recognized as the configured pytest command; bounded wrapper normalization and
a regression test were added. These runs show useful fail-closed behavior and
defect discovery, not representative semantic accuracy.

A separate real authenticated Codex-to-Codex non-Git audit exercised both fresh
processes. The first run passed two final-state criteria and returned
`indeterminate` only for an out-of-workspace provenance constraint that a
filesystem final-state snapshot cannot prove. After removing that deliberately
unverifiable constraint, the second run passed both active requirements with an
unchanged workspace digest. These runs establish adapter operability and useful
fail-closed behavior, not representative semantic accuracy.

For that reason, forensic mode is deployable for evidence extraction and
triage. Gate mode is deployable as an advisory or repository-owned mechanical
completion control, but not as an autonomous disciplinary, compliance, breach,
or semantic-correctness decision system. Delegation review and session audit are
usable as experimental developer follow-up aids, not as autonomous release
approval.

## Reproducing Qualification

```bash
python -m pytest
ruff check src tests scripts
mypy src
python -m build
python scripts/check_public_hygiene.py
python scripts/build_sbom.py --output dist/sbom.cdx.json
```

The root `.github/workflows/tests.yml` workflow runs the supported Python matrix
and a clean installed-wheel smoke test from the checked-out commit. CI artifacts
are qualification evidence only; no public tagged package release is currently
enabled.
