# Completion Evidence Case

A completion evidence case packages the evidence used to claim that an agent
task or release was complete. It is a private, portable directory containing a
canonical `case.json` manifest and only the release artifacts explicitly named
by the operator.

## Build And Verify

Build outside the captured workspace so creating the case cannot invalidate its
own snapshot:

```bash
sessionsleuth case build --workspace . --output ../release-case \
  --artifact wheel=dist/package.whl \
  --artifact sdist=dist/package.tar.gz \
  --artifact sbom=dist/sbom.spdx.json

sessionsleuth case verify ../release-case --workspace .
```

`--artifact` uses `ROLE=PATH` and can be repeated up to 64 times. Every selected
regular non-symlink file is copied into the private case directory and recorded
with its exact byte length and SHA-256. Files are not inferred from `dist/` or
another directory.

## Included Evidence

The manifest contains:

- the current bounded Git or non-Git filesystem snapshot;
- the privacy-default agent-forensics ontology and its graph digest;
- every retained integrity-checked delegation goal and standalone review;
- every retained session audit;
- every complete retained gate-ledger event chain and digest-verified latest
  gate receipt;
- every retained integrity-checked CI verification receipt;
- metadata and hashes for explicitly copied release artifacts.

Raw Codex or Claude Code JSONL is not copied. Session-audit records do retain
redacted requirement text, acceptance criteria, review summaries, and source
anchors. A case is therefore private even when no release artifact is added.

## Integrity And Authenticity

`case.json` has a domain-separated canonical digest. Embedded evidence records
also retain their native goal, review, audit, gate-event, gate-receipt, or CI
receipt digest checks. Gate events are verified as complete per-session chains,
and copied artifacts are re-read and hashed during verification.

An optional HMAC seal authenticates the case against external key material:

```bash
umask 077
openssl rand -hex 32 > /secure/case.key
sessionsleuth case build --workspace . --output ../release-case \
  --hmac-key-file /secure/case.key
sessionsleuth case verify ../release-case --workspace . \
  --hmac-key-file /secure/case.key
```

A sealed case does not pass verification when the key is omitted or wrong. The
key is never copied into the case. HMAC is shared-secret authentication, not a
public signature or non-repudiation mechanism.

Supplying a key while verifying an unsealed case also fails. This treats the
external key as policy and prevents removal of a seal from becoming an unsigned
downgrade. Verification rejects files not registered by the manifest.

## Workspace Freshness

Case construction captures the workspace before evidence collection and again
before writing the manifest. A changed endpoint fails the build. Verification
with `--workspace` recomputes the current bounded snapshot; a later edit makes
the workspace-binding check fail while preserving the original case for review.

The case does not contain a full copy of the workspace. Verification without
`--workspace` confirms manifest, embedded-record, graph, artifact, and optional
HMAC integrity but cannot prove that a live workspace still matches.

## Independent Review Input

A verified case can be supplied to a fresh semantic reviewer:

```bash
sessionsleuth review --goal-id GOAL_ID --reviewer codex \
  --evidence-case ../release-case \
  --evidence-case-hmac-key-file /secure/case.key
```

SessionSleuth verifies every deterministic case check and binds the case to the
current workspace before it creates a new goal or invokes a provider. A stale,
tampered, unsealed-when-required, or wrong-workspace case fails without leaving
a new pending goal.

The provider does not receive `case.json`, copied artifact bytes, retained goal
text, or local case paths through this option. It receives a bounded summary of
the case digest, seal and workspace-binding status, deterministic check results,
record counts, current non-stale gate/CI check IDs, stale-evidence count, whether
any latest non-superseded stale evidence still requires re-verification, and
explicit artifact roles, sizes, and hashes. Workspace files that the read-only
reviewer inspects remain subject to the provider path described in the privacy
document.

Artifact existence and integrity are not proof that the artifact behaves
correctly. A gate or CI check ID is useful only to the extent that its policy
actually exercises the relevant behavior. The reviewer must still return
`indeterminate` when the available evidence does not establish a criterion.

## Non-Guarantees

A verified case establishes that the packaged evidence is internally consistent
and, when requested, still bound to the selected workspace. It does not prove:

- that local session logs or native hook payloads were truthful or complete;
- that an LLM review is semantically correct;
- that configured tests are adequate;
- that a local digest-only case was not rewritten by an attacker with the same
  account;
- public-key identity or non-repudiation.

Use CI artifact attestations for workflow identity and an external HMAC policy
when local case authenticity matters.
