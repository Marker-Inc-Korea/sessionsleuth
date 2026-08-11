# AI Agent Forensics Ontology

SessionSleuth can transform its integrity-checked private state into a versioned
evidence graph. The graph connects workspaces, agent sessions, recovered
requirements, supersession relationships, goals, criteria, reviews, evidence
anchors, workspace snapshots, retained standalone-review history,
integrity-chained gate decisions, completion-gate receipts, and verified CI
receipts.

This is intended for questions that become difficult after many sessions or
multiple agents, such as:

- Which active requests are still failed or indeterminate?
- Which later request superseded an earlier one?
- Which session record supports one recovered requirement?
- Which reviewer assessed a goal, and which workspace digest was inspected?
- Does a pass belong to the current evidence chain or only to an older state?

## Build And Query

Build a graph from the private state associated with one or more explicitly
selected workspaces:

```bash
sessionsleuth ontology build --workspace ../api --workspace ../web \
  --output agent-forensics.json
```

Find open requirements and their immediate relationship context without an LLM
call:

```bash
sessionsleuth ontology query agent-forensics.json --open-requirements
```

Other deterministic filters can be repeated or combined:

```bash
sessionsleuth ontology query agent-forensics.json \
  --node-type review --status fail --format json
sessionsleuth ontology query agent-forensics.json \
  --predicate superseded_by
sessionsleuth ontology query agent-forensics.json \
  --related-to urn:sessionsleuth:goal:GOAL_ID
sessionsleuth ontology query agent-forensics.json --stale-only
sessionsleuth ontology query agent-forensics.json --since 2026-08-11T00:00:00Z
sessionsleuth ontology query agent-forensics.json --reverification-plan
```

An exported `session-audit.v1` document can be supplied with repeatable
`--audit` options. It must be bound to one of the selected workspaces.

## Privacy Defaults

The default graph contains content hashes and structural metadata, not raw goal,
requirement, review, evidence-reference, session-ID, source-name, or workspace
path text. Use `--include-content` only when the graph will remain within the
same confidentiality boundary. Use `--show-paths` separately when raw selected
workspace paths are required.

Neither option includes the raw session transcript. A graph built with content
or paths enabled should be handled as private review state, not as a public
report.

## Provenance And Integrity

Goal, every retained standalone-review, session-audit, gate-ledger event,
current per-session gate-receipt, and CI receipt documents are loaded through
bounded state readers and their declared digests are verified. Gate
receipts produced before v0.10.0 do not carry an independent receipt digest;
they remain readable by existing status views but are omitted from the ontology
and counted in `scope.unverified_gate_receipts_omitted`. A review embedded in a
verified session audit is marked `embedded_reference` because it is a projection
of the full review receipt.

Every edge names the canonical SHA-256 of the source document that asserted the
relationship. Stable URN identifiers and sorted output make the graph digest
reproducible across builds from the same evidence, even though `generated_at`
changes.

Semantic relationships recovered by an LLM remain claims, not ground truth.
For example, `superseded_by` is represented as `proposed` with the confidence
recorded by the requirement ledger. Mechanical source binding does not make the
semantic interpretation infallible.

## Vocabulary

The v1 contract defines these main classes:

`workspace`, `agent`, `session`, `source_artifact`, `session_audit`, `goal`,
`requirement`, `criterion`, `review`, `evidence_anchor`, `workspace_snapshot`,
`gate_receipt`, `gate_event`, and `ci_receipt`.

Relations include `scoped_to`, `performed_by`, `extracted_by`, `derived_from`,
`contains`, `superseded_by`, `supported_by`, `reviews`, `assesses`, `implements`,
`bound_to`, `resulted_in`, `current_for`, `preceded_by`, and `invalidated_by`.
Their domain, range, and description are embedded in every graph so a consumer
does not need an undocumented interpretation.

## Temporal State And Re-verification

Graph construction captures a complete bounded current workspace snapshot when
available. A review or gate receipt bound to another snapshot becomes `stale`.
A previously passing requirement assessed by a stale session review also
becomes `stale`. CI receipts become stale when their commit differs from the
current Git HEAD.

`--reverification-plan` returns stale requirements, reviews, gate/CI evidence,
and the explicit check IDs present in those records. This is selective across
independent goals and reviews: current evidence for one goal is not invalidated
merely because another goal is stale.

All stale historical nodes remain queryable with `--stale-only`. The executable
re-verification plan excludes an older stale review or gate event once a newer
event in the same `preceded_by` chain exists. If the newest event is also stale,
only that newest unresolved event remains actionable. This prevents completed
re-verification from leaving a permanently open plan while preserving history.

SessionSleuth does not infer an undocumented file-to-requirement dependency.
When one review assessed several criteria against one workspace snapshot, a
snapshot change conservatively makes that review's passing assessments stale.
More granular invalidation requires explicit future dependency evidence rather
than guessing from file names or reviewer prose.

## Scope And Non-Goals

This v1 format is a SessionSleuth-specific JSON ontology contract and populated
property graph. It is not an OWL/RDF reasoner, does not claim compatibility with
external knowledge-graph products, and does not infer facts absent from the
validated state.

The current graph includes all retained session audits, every current delegated
goal and retained standalone review, every integrity-checked gate-ledger
decision, the latest digest-verified receipt for each retained gate session, and
every retained verified CI receipt. The graph reports this scope in
`scope.historical_completeness`.

Historical completeness is still bounded by local retention. Deleted state,
unsupported agent activity, and gate events that were never recorded cannot be
reconstructed.

The graph is an analysis and coordination layer. It does not grant an agent
write access, automatically repair failed requirements, or replace independent
review and human escalation for high-risk decisions.
