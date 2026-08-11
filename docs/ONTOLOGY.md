# AI Agent Forensics Ontology

SessionSleuth can transform its integrity-checked private state into a versioned
evidence graph. The graph connects workspaces, agent sessions, recovered
requirements, supersession relationships, goals, criteria, reviews, evidence
anchors, workspace snapshots, and completion-gate receipts.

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

Goal, latest-review, session-audit, and current gate-receipt documents are loaded
through bounded state readers and their declared digests are verified. Gate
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
and `gate_receipt`.

Relations include `scoped_to`, `performed_by`, `extracted_by`, `derived_from`,
`contains`, `superseded_by`, `supported_by`, `reviews`, `assesses`, `implements`,
`bound_to`, and `resulted_in`. Their domain, range, and description are embedded
in every graph so a consumer does not need an undocumented interpretation.

## Scope And Non-Goals

This v1 format is a SessionSleuth-specific JSON ontology contract and populated
property graph. It is not an OWL/RDF reasoner, does not claim compatibility with
external knowledge-graph products, and does not infer facts absent from the
validated state.

The current graph includes all retained session audits, every current delegated
goal, each goal's latest review, and the latest digest-verified gate receipt per
selected workspace. It does not yet preserve every historical standalone review
or gate receipt as a complete event timeline. That limitation is declared in the
graph `scope.historical_completeness` field.

The graph is an analysis and coordination layer. It does not grant an agent
write access, automatically repair failed requirements, or replace independent
review and human escalation for high-risk decisions.
