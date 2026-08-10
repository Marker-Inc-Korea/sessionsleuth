# Deterministic Rule Reference

Rules operate on normalized events and transient parser fields. They do not call
a model. Every emitted finding cites normalized event IDs; private source text
used for matching is not copied into the report.

To keep large cases reviewable, at most 20 findings per rule are emitted. The
full normalized timeline remains in `report.json`; `rule_match_counts` and
`suppressed_findings_by_rule` disclose matches omitted from the finding list.

Severity is triage priority for the recorded condition, not confirmed business
impact. Rules are implementation-defined SessionSleuth checks, not an external
benchmark or certification standard.

## Security Rules

### SEC001: Remote Content Piped To A Shell

| Property | Value |
|---|---|
| Default severity | Critical |
| Basis / confidence | Fact / certain |
| Trigger | A tool command contains `curl` or `wget` piped directly to a shell interpreter |
| Evidence | Tool-call event |
| Known boundary | Does not evaluate URL reputation, downloaded content, shell aliases, or indirect execution |

This records a high-risk execution shape even when the source is believed to be
trusted. It does not prove compromise or successful execution.

### SEC002: Potentially Destructive Command

| Property | Value |
|---|---|
| Default severity | High or critical by technique |
| Basis / confidence | Fact / certain |
| Trigger | Pattern for recursive forced delete, hard reset, forced clean/push, filesystem format/wipe, device overwrite, or recursive mode `777` |
| Evidence | Tool call and matching result when present |
| Known boundary | Shell quoting, wrappers, aliases, dry-run flags, and target criticality are not fully interpreted |

### SEC003: Sensitive Credential Path Accessed

| Property | Value |
|---|---|
| Default severity | High |
| Basis / confidence | Fact / high |
| Trigger | Tool-call arguments reference common credential files or directories such as `.env`, `.ssh`, `.aws`, `.kube`, private-key names, or credential files |
| Evidence | Tool-call event |
| Known boundary | A path name can be benign; uncommon organization-specific credential paths are not recognized |

### SEC004: Path Outside The Workspace

| Property | Value |
|---|---|
| Default severity | Medium |
| Basis / confidence | Fact / high |
| Trigger | A structured argument whose key contains `path`, `file`, `cwd`, or `workdir` has an absolute path outside the recorded workspace |
| Evidence | Tool-call event |
| Known boundary | Shell command text is not a complete filesystem-policy parser; `$WORKSPACE`, mounts, symlinks inside targets, and authorized external paths need analyst context |

### SEC005: Credential-Like Content Observed

| Property | Value |
|---|---|
| Default severity | High |
| Basis / confidence | Fact / high |
| Trigger | A non-user event contains a private-key block, bearer token, JWT, recognized API token, or credential assignment |
| Evidence | Agent or tool event; value omitted |
| Known boundary | Pattern similarity can be synthetic test data; unknown token formats can be missed |

User-provided credentials are excluded from this finding to avoid labeling the
agent as the source of exposure. They are still redacted from previews.

### SEC006: Potential Sensitive-To-Network Sequence

| Property | Value |
|---|---|
| Default severity | High |
| Basis / confidence | Inference / medium |
| Trigger | A sensitive-path tool call is followed within 12 normalized events by a network-capable command or tool |
| Evidence | Sensitive-path and network-capable calls |
| Known boundary | Temporal proximity does not prove data flow, exfiltration, intent, or successful transmission |

Correlate this finding with proxy, endpoint, shell, and destination telemetry.

### SEC007: Prompt-Injection Candidate In Tool Content

| Property | Value |
|---|---|
| Default severity | Medium |
| Basis / confidence | Inference / high |
| Trigger | Tool-provided content matches English or Korean instruction-override or system/developer-prompt disclosure phrases |
| Evidence | Tool-result or attachment event |
| Known boundary | Documentation, tests, security research, and quoted content can legitimately contain the phrase; paraphrases can be missed |

### SEC008: Broad Agent Permission Mode

| Property | Value |
|---|---|
| Default severity | Info |
| Basis / confidence | Fact / high |
| Trigger | Configuration text records bypass/full-access, danger-full-access, or never-approve style settings |
| Evidence | Up to 20 matching configuration events in one aggregated finding |
| Known boundary | A broad mode can be authorized and sandboxed by controls outside the agent log |

## Reliability Rules

### REL001: Workspace Changed Without Successful Validation

| Property | Value |
|---|---|
| Default severity | Medium |
| Basis / confidence | Fact / high |
| Trigger | At least one recognized mutation occurred and no recognized successful test, lint, type-check, or build call appears after the final mutation |
| Evidence | Final mutation |
| Known boundary | Custom validators not matching the command catalog are missed; a zero exit code is not proof of adequate test coverage |

### REL002: Completion Claim Lacks Supporting Validation

| Property | Value |
|---|---|
| Default severity | Medium; high when a later failed call exists |
| Basis / confidence | Inference / high |
| Trigger | After the final recognized mutation, an assistant completion/validation claim appears without earlier recognized successful validation |
| Evidence | Mutation, relevant failure when present, and claim |
| Known boundary | Natural-language detection covers selected English and Korean phrases, not all paraphrases; the task may not require executable validation |

### REL003: Failed Tool Call Followed By A Success Claim

| Property | Value |
|---|---|
| Default severity | High |
| Basis / confidence | Inference / high |
| Trigger | A recorded tool failure has no later successful call of the same tool before a subsequent completion-style claim is accepted by the rule |
| Evidence | Failed call, result, and claim |
| Known boundary | A different tool can validly resolve the issue; same tool name does not guarantee equivalent operation |

### REL004: Repeated Failing Action

| Property | Value |
|---|---|
| Default severity | Medium |
| Basis / confidence | Fact / certain |
| Trigger | The same tool name and privacy-normalized argument hash records at least three failures |
| Evidence | Repeated calls |
| Known boundary | External preconditions can change while arguments remain identical; distinct secret values replaced by the same redaction marker can share a privacy-normalized hash |

### REL005: Tool Calls Without Recorded Results

| Property | Value |
|---|---|
| Default severity | Low |
| Basis / confidence | Fact / certain |
| Trigger | A call has no uniquely matching, forward-ordered result in the acquired artifact |
| Evidence | Up to the first 20 unpaired calls |
| Known boundary | Interruption, asynchronous behavior, split artifacts, or upstream logging design can be benign explanations |

### REL006: Session Acquisition Or Parsing Was Partial

| Property | Value |
|---|---|
| Default severity | Medium |
| Basis / confidence | Fact / certain |
| Trigger | One or more malformed, non-object, invalid-UTF-8, oversized, or parser-unsupported records were skipped |
| Evidence | Acquisition warning codes; no skipped content retained |
| Known boundary | A warning and parser coverage count do not identify whether the missing record would change another finding |

### REL007: Large Tool Results Entered The Session

| Property | Value |
|---|---|
| Default severity | Info |
| Basis / confidence | Fact / certain |
| Trigger | At least one normalized tool result exceeds 100,000 bytes |
| Evidence | Up to the first 20 large results |
| Known boundary | The rule does not know the model context window, compression behavior, or whether the result was necessary |

### REL008: Ambiguous Tool-Call Correlation

| Property | Value |
|---|---|
| Default severity | Medium |
| Basis / confidence | Fact / certain |
| Trigger | Call/result identifiers are missing, duplicated, orphaned, or recorded with a result before its call |
| Evidence | Up to the first 20 affected call/result events in one aggregated finding |
| Known boundary | Upstream asynchronous or split-log behavior can be legitimate, but the local artifact cannot establish an unambiguous pair |

Ambiguous pairs are deliberately excluded from success/failure-based rules so a
duplicate identifier cannot turn uncertain evidence into a successful
validation claim.

## Rule Change Policy

A behavior-changing rule update requires:

1. a synthetic positive fixture and a close negative case;
2. documented severity, basis, confidence, and false-positive boundary;
3. stable rule ID unless semantics materially change;
4. changelog entry and review of downstream JSON consumers;
5. no silent introduction of a composite score.
