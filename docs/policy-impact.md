# Policy impact analysis

`numbat rules compare` compares a baseline policy with a candidate policy over
one explicit, caller-supplied file of normalized events. It answers a narrow
question before a rule change ships: **what changes in coverage, matches,
findings, and enforcement eligibility on this corpus?** It is deterministic,
offline, and read-only. It does not scan agent artifacts, contact a network,
execute captured commands, provide a built-in or bundled corpus, or change
enforcement defaults.

The feature is CLI-adjacent and versioned separately from the wire record
schema (`0.5.0`): its machine-readable stream uses
[`rules-compare-result.v1`](schema/rules-compare-result.v1.md). The existing
`rules-test-result.v1` stream is unchanged.

## Quick start

```sh
# Compare the built-in effective catalog with itself (baseline sanity check).
numbat rules compare --fixture events.ndjson

# Compare an operator baseline against a candidate rule set.
numbat rules compare \
  --fixture events.ndjson \
  --baseline-no-builtin-rules --baseline-rules-dir baseline-policy \
  --candidate-no-builtin-rules --candidate-rules-dir candidate-policy \
  --fail-on new-finding \
  --fail-on enforcement-expansion
```

Each side loads rules exactly like `rules check`, `rules list`, and
`rules test`: built-in rules are included unless `--*-no-builtin-rules` is set,
operator rules are added from `--*-rules-dir` (repeatable) and replace a
same-id built-in definition completely, and a disabled rule is omitted from the
compiled catalog. An empty effective catalog is a configuration error (exit 2).
Each side gets its own immutable compiled engine and its own sequence tracker;
baseline state can never satisfy a candidate sequence or vice versa.

Try the synthetic, sanitized demo in
[`examples/policy-impact/`](../examples/policy-impact/README.md): it fails
`new-finding` and `enforcement-expansion` on an over-broad rule, then passes the
same gates after the rule is narrowed.

## Flags

```
--fixture FILE                 NDJSON event file to compare (required)
--baseline-rules-dir DIR       baseline operator rules to add or replace by id
                               (repeatable)
--baseline-no-builtin-rules    baseline: load only --baseline-rules-dir rules
--candidate-rules-dir DIR      candidate operator rules to add or replace by id
                               (repeatable)
--candidate-no-builtin-rules   candidate: load only --candidate-rules-dir rules
--fail-on GATE                 opt-in regression gate; repeatable (see below)
--json                         emit the rules-compare-result.v1 NDJSON stream
```

`--no-builtin-rules` requires at least one corresponding `--*-rules-dir`, each
directory must contain at least one rule file, and duplicate rule ids across
directories or files are rejected before the stream starts.

## What is compared

### Effective catalog

Before reading the fixture, the comparison snapshots each compiled catalog and
emits a `catalog_change` record for every rule difference, sorted by rule id.
Change kinds are `rule_added`, `rule_removed`, `rule_version_changed`,
`rule_severity_changed`, `rule_enforcement_eligibility_changed`,
`rule_mode_changed` (`engine` versus `sequence`), and
`rule_definition_changed`.

Each catalog entry carries `definition_fingerprint`, a deterministic SHA-256
digest of the effective detection definition that is not already catalog
metadata: the expression or ordered sequence steps plus resolved window and
finding cap, tags, and deny message. It detects source edits, including
formatting-only edits, as a structural digest without running a second
compiler. It is not a confidentiality mechanism for secret material embedded
in a rule expression or message. It ignores title and description and is
**not** a proof of semantic equivalence. Fingerprint changes are reported as catalog changes and
also appear as event-level match changes when they affect the fixture.

Catalog differences are reported but do **not** trigger gates by themselves.
Enabling an unused rule, or bumping a rule version with no match change, is
informational unless a gate observes a change on the fixture.

### Events and stable identity

The fixture is read line by line as NDJSON normalized events (the current event
wire schema, `0.5.0`). Blank lines are skipped but counted for line numbers. A
bare event or an exported event record with `"record_type": "event"` is
accepted; any other non-empty `record_type` (for example `finding`,
`enforcement`, `indicator`, or `scan_summary`) is rejected as a non-event
record and stops the run. Non-event lines are never evaluated.

A match identity is `(fixture line, event id, rule id, via)`, where `via` is
`engine` for a single-event rule or `sequence` for a completed sequence chain.
Rule version, severity, finding presence, and enforcement eligibility are
attributes, not identity components. A version bump, severity change, or
enforcement flag change on a rule that already matched is reported as an
attribute change on the same identity, never as a removal plus addition.

Per event, comparison reports only changed or coverage-different lines, in
fixture order:

| Change | Meaning |
| --- | --- |
| `match_added`, `match_removed` | The identity is present on one side only. |
| `finding_added`, `finding_removed` | A detection finding appears or disappears, including quota-suppressed transitions. |
| `enforcement_added`, `enforcement_removed` | Offline enforce-eligibility appears or disappears on a matched rule. |
| `rule_version_changed`, `severity_changed` | Attribute change on an identity present on both sides. |

A changed identity carries its `baseline` and/or `candidate` state:
`rule_version`, `severity`, `finding`, and `enforcement_eligible`.

Enforcement eligibility here is the same offline judgment as the live enforce
path's rule qualification (including shell-enforcement safety): it means the
evaluator proved an enforce-eligible match under the rule's gates. It never
means a host blocked anything; this command never calls it "blocked". Entries
in a sequence rule's uncapped enforcement channel produce matches with
`finding: false, enforcement_eligible: true`, so a quota-suppressed chain still
shows up as a match/enforcement change.

Sequence evaluation reuses the existing tracker with its default configuration:
correlation follows the existing partition rules (session id, or artifact path
when a session id is absent), wall-clock and event-count windows apply, steps
match in order, `max_matches` finding quotas apply per rule and partition, and
a repeated `event_id` within a partition is ignored by the tracker. Single-event
rules evaluate every fixture line; because identity includes the fixture line,
duplicate event ids across lines are compared independently per line and counted
in the summary. A missing `event_id` fails event validation.

### Coverage and uncertainty

Each evaluated event reports per-side coverage:

- `shell_parse`: `ok`, `degraded`, or `unusable`. `ok` also covers events that
  needed no shell analysis. `unusable` means stateless rules and sequence steps
  that read `shell_commands` without a `shell_parse_failed` guard were not
  evaluated on that event, so a missing match is not a clean no-match.
- `sequence_tracker_active`: true when that side's compiled catalog contains at
  least one sequence rule. It does not by itself prove this event entered a
  window.

Coverage is compared per event: `regressed` when the candidate's shell-parse
health is worse than the baseline's (`ok` < `degraded` < `unusable`),
`improved` when it is better, otherwise no change is reported. The summary
aggregates per-side counts and regression/improvement totals. A degraded or
unusable shell analysis is not a crash: it is reported as coverage and only
fails the relative `coverage-degraded` gate if that gate is requested. A
tracker error that is not a shell-analysis diagnostic is an evaluator failure.

Because `coverage-degraded` is relative, two policies can both have degraded or
unusable shell analysis and still pass that gate. The summary therefore also
reports an absolute `evaluation` classification:

- `complete`: every compared event had `shell_parse: ok` on both sides.
- `degraded`: no side had `unusable`, and at least one side had `degraded`.
- `incomplete`: at least one side had `unusable` shell analysis.
- `indeterminate`: the run stopped early with `status: "partial"`.

These classes describe evaluation reliability relative to the supplied fixture
and effective catalogs; they do not assert anything about unseen traffic.
Text output prints `evaluation=...` and a `coverage_note` whenever evaluation
is not complete. Consumers that require reliable shell analysis should require
`summary.evaluation == "complete"` in addition to a passing gate outcome; a
passing `coverage-degraded` gate only means coverage did not regress. An empty
fixture has no compared events, so it completes with `evaluation: "complete"`
and a passing or not-requested gate outcome; CI that must not pass on an empty
corpus should also require `summary.events_compared > 0`.

The run is conservative about incomplete evidence. A malformed JSON line,
event-validation failure, non-event record, non-empty record_type rejection,
oversized line, truncated input, scanner/IO error, per-rule CEL runtime error,
or sequence-tracker failure emits an error `event_result`, stops reading the
fixture immediately, marks the summary `status: "partial"`, and marks every
requested gate `unchecked`. No gate is reported as passed or failed on a
partial run. This includes coverage uncertainty: the command never treats a
partial stream or an incomplete summary as a clean result.

### Gates

Gates are opt-in and repeatable via `--fail-on`; duplicates are ignored and
output always lists them in this canonical order:

| Gate | Fails when |
| --- | --- |
| `new-finding` | Any `match_added` or `finding_added` change is observed. |
| `removed-finding` | Any `match_removed` or `finding_removed` change is observed. |
| `enforcement-expansion` | Any `enforcement_added` change is observed. |
| `severity-increase` | A matched identity's severity increases (lowering it never fails). |
| `coverage-degraded` | Candidate shell-parse coverage regresses relative to baseline on any event. |

Each gate reports `passed`, `failed`, or `unchecked` (on a partial run), plus
its violation count. A violation is counted per change on an event. Requested
gates that are not observed pass; if no gates are requested the summary reports
`gate_outcome: "not_requested"` and the command exits 0 on a completed run.

Gate outcomes describe observed changes, not absolute evaluation confidence. A
completed run with equally degraded or unusable coverage on both sides passes
`coverage-degraded` and exits 0; inspect `summary.evaluation` when complete
shell analysis is a requirement. `coverage-degraded` semantics are unchanged
and no separate absolute-coverage gate is defined.

### Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | Comparison completed and all requested gates passed, or none were requested. |
| `1` | Comparison completed and at least one requested gate failed. |
| `2` | Usage, flag, gate-name, fixture-open, or rule-load/compile error before the stream starts; stdout is empty. |
| `3` | Comparison is indeterminate/partial (malformed or non-event input, oversized line, scan failure, evaluator or sequence failure). The stream still ends with a `summary` carrying `status: "partial"` and gates `unchecked`. |
| `4` | Handled stdout delivery failure (`write rules-compare-result:` on stderr). The remainder of the stream is short-circuited and no terminal summary may be present. |

As with `rules test --json`, exit status alone does not prove a delivered
result: consumers must require a well-formed stream terminated by exactly one
`summary` object whose status and gate outcomes are compatible with the exit
code. A signal-encoded termination (for example SIGPIPE) or missing summary is
indeterminate, not a clean pass.

## Output

Text mode prints a one-line catalog header, each catalog change (including a
shortened definition fingerprint), each changed event with its rule changes,
and a terminal summary of counts, deltas, coverage, evaluation, gates, and any
stopping line.

`--json` emits one JSON object per line, matching the text records one-to-one:

1. `catalog_change` records sorted by rule id, before any fixture line is read.
2. `event_result` records only for events with a finding change, coverage
   difference, or error, in fixture order.
3. Exactly one terminal `summary` record.

Output is deterministic for identical inputs and flags; it contains rule ids,
versions, severities, counts, and reason messages, never event commands, file
paths, content previews, or other raw event fields. See
[`rules-compare-result.v1`](schema/rules-compare-result.v1.md) for every field.

## Security, privacy, and resource limits

- The fixture is opened read-only, one line at a time. Input bytes are never
  modified; avoid pointing `--fixture` at a file you cannot read or should not
  process.
- Memory is bounded by one scanner line buffer (64 MiB cap), the compiled rule
  catalogs, and two bounded sequence trackers. The command does not accumulate
  per-event results or transcript content. A line over the cap stops the run as
  a partial `scan` failure.
- Rule expressions are the same CEL environment used by `rules test`; captured
  commands are parsed only as existing evaluator input and are never executed.
- No network calls, DNS lookups, or telemetry occur. Rules and fixtures are
  loaded only from the explicit directories and file passed on the command line.
- Output contains metadata only, so redaction is preserved by construction. It
  never includes event commands, tool payloads, event file paths, or content
  previews. Exported event records (`scan --emit events`) are already redacted
  and may omit content that content-dependent rules need; comparing them is
  safe, but a match change may reflect redaction/truncation rather than a pure
  policy difference. Use the same corpus for baseline and candidate and note
  this qualification in CI.
- Malformed-record diagnostics can echo the invalid line's `event_id` and the
  offending metadata value (for example an invalid `event_type` or tag), but
  never commands, tool payloads, or content previews. Treat fixtures as
  untrusted and avoid secrets in metadata. Text output quotes any echoed field
  containing a non-printable rune (controls, line separators, bidirectional
  format characters, and other non-printable runes) so it cannot inject lines,
  escape sequences, or visual reordering into a terminal. JSON output is valid
  JSON and escapes control characters and line separators per JSON encoding;
  bidirectional format characters remain valid string content, so consumers
  that display decoded JSON strings in a terminal should treat them as
  untrusted text.
- The fixture is an explicit input. The command never auto-discovers agent
  session histories and never uploads fixtures or reports.

## CI example

The [demo CI workflow](../examples/policy-impact/ci/policy-impact.yml) shows an
opt-in gate job: build the binary, compare the candidate rule directory against
the baseline on a checked-in synthetic fixture, emit the NDJSON stream, and
treat exit `1` as a gate failure and exit `3` as indeterminate. Keep baseline
and candidate corpora deterministic and free of real secrets; do not run the
comparison against private session histories in shared CI logs.

## Design status

The proposed design and its alternatives are recorded in the
[Policy impact analysis RFC](rfc/policy-impact-analysis.md). It is an
unapproved local design proposal, not an accepted upstream design.
