# rules-compare-result.v1

`numbat rules compare --json` emits an NDJSON result stream on stdout. This
document is the authoritative machine-readable contract; unknown fields are
reserved for additive evolution. The schema version is independent of the
event/finding wire schema (`model.SchemaVersion`, currently `0.5.0`) and of
`rules-test-result.v1`, because this describes a CLI-adjacent policy comparison
over explicitly supplied events.

- Every line is one JSON object with `type` and `schema_version`.
- Zero or more `catalog_change` objects appear first, sorted by `rule_id`.
  They are derived from the two compiled effective catalogs before any fixture
  line is read.
- Zero or more `event_result` objects follow in fixture order. An event is
  emitted only when at least one finding/eligibility/version/severity change is
  observed, when coverage differs between the sides, or when the line stops the
  comparison with an error. Lines with no changes and equal coverage are
  counted in the summary but produce no `event_result`.
- Exactly one terminal `summary` object.
- Stdout carries only these objects; diagnostics go to stderr.

Exit codes:

- `0`: stream complete, `summary.status == "completed"`, and
  `summary.gate_outcome` is `"passed"` or `"not_requested"`.
- `1`: stream complete, `summary.status == "completed"`, and at least one
  requested gate failed (`summary.gate_outcome == "failed"`). This is a
  well-formed gate result, not a delivery error.
- `2`: usage, gate-name, fixture-open, or rule-load/compile error before the
  stream starts; stdout is empty.
- `3`: stream complete with `summary.status == "partial"` and
  `summary.gate_outcome == "unchecked"` (malformed input, non-event record,
  oversized/truncated/scan failure, evaluator or sequence failure).
- `4`: handled stdout delivery failure for some record (catalog change, event
  result, or summary). Stderr carries `write rules-compare-result:`; the stream
  may be partial and may have no terminal `summary`.

Exit code alone does not identify a delivered result. A signal-encoded
termination (for example SIGPIPE), a truncated final JSON line, or a missing
terminal `summary` is indeterminate. Consumers must require a well-formed
stream terminated by exactly one `summary` object compatible with the exit
status, and read the summary rather than inferring completeness from the exit
code.

## Change kinds and ordering

`changes` arrays use fixed per-record-kind order:

- Event identity changes: absent-to-present identity emits `match_added`, then
  `finding_added` if a finding exists, then `enforcement_added` if eligible.
  Present-to-absent emits `match_removed`, then `finding_removed`, then
  `enforcement_removed`. A present identity emits, in order, `finding_added`,
  `finding_removed`, `enforcement_added`, `enforcement_removed`,
  `rule_version_changed`, `severity_changed`, omitting unchanged aspects.
  At least one change is present.
- Event `changes` entries are sorted by `(rule_id, via)`.
- Catalog changes: `rule_added` or `rule_removed` alone, or for a rule on both
  sides, in order `rule_version_changed`, `rule_severity_changed`,
  `rule_enforcement_eligibility_changed`, `rule_mode_changed`,
  `rule_definition_changed`. At least one is present.

Stable match identity is `(fixture_line, event_id, rule_id, via)`. Version,
severity, finding, and enforcement state are attributes, so a version bump,
severity change, or eligibility change on an existing match is reported on the
same `Change`, never as a removal plus addition. A rule removed from the catalog
does remove its matches.

## catalog_change

```
{
  "type": "catalog_change",
  "schema_version": "rules-compare-result.v1",
  "rule_id": "example.curl_upload",
  "changes": ["rule_added"],
  "candidate": {
    "rule_version": "1.0",
    "severity": "high",
    "enforcement_eligible": true,
    "mode": "engine",
    "definition_fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }
}
```

- `type`: `"catalog_change"`.
- `schema_version`: `"rules-compare-result.v1"`.
- `rule_id` (string, required): compiled rule id.
- `changes` (array of enum, required): change kinds listed above.
- `baseline` / `candidate` (object, optional): omitted when the rule is absent
  on that side. Present fields:
  - `rule_version` (string, required)
  - `severity` (string, required): declared rule severity (`info`, `low`,
    `medium`, `high`, `critical`).
  - `enforcement_eligible` (bool, required): whether the rule declares
    `enforce: true` and is otherwise eligible for the live enforce path. The
    live path still checks mode and shell-enforcement-safety per event; this
    catalog field does not prove any event was blocked.
  - `mode` (string enum, required): `engine` for a single-event rule,
    `sequence` for a sequence rule.
  - `definition_fingerprint` (string, required): lowercase 64-hex SHA-256
    digest of the effective detection definition and response fields not
    already in catalog metadata: expression or ordered sequence steps plus
    resolved window and finding cap, tags, and deny message. The encoding is
    length-prefixed and deterministic. It detects source edits, including
    whitespace/formatting edits, without exposing source, and is not a
    confidentiality mechanism for secret material embedded in a rule
    expression or message. Title and description edits do not change it. It is
    a structural definition fingerprint, **not** a semantic-equivalence or
    behavior proof.

Catalog-only changes are reported but do not by themselves trigger gates.
Expression and sequence-definition edits are reported as
`rule_definition_changed` (with differing `definition_fingerprint` values) in
addition to any observed effect on `event_result` records and summary deltas.

## event_result

```
{
  "type": "event_result",
  "schema_version": "rules-compare-result.v1",
  "fixture_line": 4,
  "event_id": "demo-e4",
  "status": "completed",
  "changes": [
    {
      "rule_id": "example.curl_upload",
      "via": "engine",
      "changes": ["match_added", "finding_added", "enforcement_added"],
      "candidate": {
        "rule_version": "1.0",
        "severity": "high",
        "finding": true,
        "enforcement_eligible": true
      }
    }
  ],
  "coverage": {
    "baseline": {"shell_parse": "ok", "sequence_tracker_active": false},
    "candidate": {"shell_parse": "ok", "sequence_tracker_active": false}
  }
}
```

- `type`: `"event_result"`.
- `schema_version`: `"rules-compare-result.v1"`.
- `fixture_line` (int, required): 1-based fixture line. Blank lines are skipped
  and receive no result.
- `event_id` (string, optional): decoded event id; absent when decoding failed
  before an id was known.
- `status` (string enum, required):
  - `completed`: both sides evaluated the event. Changes and coverage still
    report findings of coverage uncertainty; a completed event does not prove
    full evaluation of shell-dependent rules (see coverage).
  - `malformed_input`: the line failed JSON decode, event validation, or the
    non-event record check, or the input stream could not be scanned (line over
    64 MiB, IO error). `error.kind` is `decode`, `validate`, `non_event_record`,
    or `scan`. Processing stops after this record.
  - `evaluation_failure`: a rule's CEL program errored at runtime or the
    sequence tracker failed with a non-shell diagnostic. Matches from other
    rules on the same event still appear in `changes`; every failing rule is
    named in the appropriate `evaluator_errors` array. `error.kind` is
    `sequence` when a tracker failure occurred, otherwise `evaluation`.
    Processing stops after this record.
- `changes` (array, optional): changed match identities, sorted by
  `(rule_id, via)`. Omitted when empty. Each entry:
  - `rule_id` (string, required)
  - `via` (string enum, required): `engine` or `sequence`.
  - `changes` (array of enum, required): change kinds listed above.
  - `baseline` / `candidate` (object, optional): one side's observed state for
    this identity; omitted when that side did not observe it. Fields:
    - `rule_version` (string, required)
    - `severity` (string, required)
    - `finding` (bool, required): whether a detection finding was emitted. A
      sequence finding quota can suppress this while enforcement eligibility
      remains.
    - `enforcement_eligible` (bool, required): an offline proven
      enforce-eligible match under the rule's gates, including shell-safety.
      It does not apply host lifecycle/mode/output gates and never asserts that
      a host blocked anything. Entries from a sequence rule's uncapped
      enforcement channel can create an identity with `finding: false` and
      `enforcement_eligible: true`.
- `coverage` (object, optional): emitted whenever the event was evaluated
  (status `completed` or `evaluation_failure`):
  - `baseline` / `candidate` (object, required):
    - `shell_parse` (string enum, required): `ok`, `degraded`, or `unusable`.
      `ok` also covers events that needed no shell analysis. `degraded` and
      `unusable` mean shell analysis was incomplete; `unusable` means
      stateless rules and sequence steps reading `shell_commands` without
      `shell_parse_failed` were not evaluated on this event, so a missing
      match must not be read as a clean no-match. This mirrors
      `rules-test-result.v1` coverage classification.
    - `sequence_tracker_active` (bool, required): true when that side's
      compiled catalog contains at least one sequence rule. It does not prove
      this event entered a window.
  - `change` (string enum, optional): `regressed` when candidate shell-parse
    health is worse than baseline (`ok` < `degraded` < `unusable`), `improved`
    when better. Omitted when equal.
- `baseline_evaluator_errors` / `candidate_evaluator_errors` (array, optional):
  per-side evaluator failures.
  - `rule_id` (string, optional): absent when the failure was not attributable
    to one rule (for example a sequence tracker error).
  - `message` (string, required): safe diagnostic, not raw CEL text or event
    content.
- `error` (object, optional): present when `status` is not `completed`.
  - `kind` (string enum, required): `decode`, `validate`, `non_event_record`,
    `scan`, `evaluation`, or `sequence`.
  - `message` (string, required): includes the fixture line when applicable.

## summary

```
{
  "type": "summary",
  "schema_version": "rules-compare-result.v1",
  "status": "completed",
  "evaluation": "complete",
  "gate_outcome": "failed",
  "events_compared": 4,
  "events_with_changes": 1,
  "baseline_rules": 2,
  "candidate_rules": 3,
  "baseline_enforce_eligible_rules": 1,
  "candidate_enforce_eligible_rules": 2,
  "baseline_matches": 2,
  "candidate_matches": 3,
  "baseline_findings": 2,
  "candidate_findings": 3,
  "unchanged_matches": 2,
  "matches_added": 1,
  "matches_removed": 0,
  "findings_added": 1,
  "findings_removed": 0,
  "enforcement_added": 1,
  "enforcement_removed": 0,
  "version_changes": 0,
  "severity_changes": 0,
  "catalog": {"added": 1, "removed": 0, "changed": 0},
  "coverage": {
    "baseline_shell_parse": {"ok": 4, "degraded": 0, "unusable": 0},
    "candidate_shell_parse": {"ok": 4, "degraded": 0, "unusable": 0},
    "baseline_sequence_tracker_active": false,
    "candidate_sequence_tracker_active": false,
    "regressions": 0,
    "improvements": 0
  },
  "gates": [
    {"gate": "new-finding", "outcome": "failed", "violations": 1},
    {"gate": "enforcement-expansion", "outcome": "failed", "violations": 1}
  ],
  "numbat_version": "v0.3.0",
  "record_schema": "0.5.0"
}
```

- `status` (string enum, required): `completed` if every fixture line was
  processed, `partial` if a line stopped the comparison. A `completed` run can
  still fail gates; see `gate_outcome`.
- `evaluation` (string enum, required): evaluation reliability relative to the
  supplied fixture and effective catalogs, independent of gate outcomes:
  - `complete`: every compared event had shell-parse coverage `ok` on both
    sides (vacuously true when `events_compared` is 0; an empty fixture can
    pass, so require `events_compared > 0` if that must not happen).
  - `degraded`: no side had `unusable`, and at least one side had `degraded`
    shell-parse coverage on at least one event. Shell-dependent matches may be
    incomplete even if gates pass.
  - `incomplete`: at least one compared event had `unusable` shell-parse
    coverage on a side. Shell-dependent rules or steps without a
    `shell_parse_failed` guard were not evaluated on that event.
  - `indeterminate`: `status` is `partial`; no reliable conclusion is claimed.
- `gate_outcome` (string enum, required): `not_requested` (no gates and
  completed), `passed` (completed, all requested gates passed), `failed`
  (completed, at least one requested gate failed), or `unchecked` (partial run;
  every requested gate is also reported with outcome `unchecked`). A passed
  outcome is relative to the requested gates and does not imply
  `evaluation == "complete"`.
- `events_compared` (int, required): fixture lines that reached both sides'
  evaluation, including a final line that ended in `evaluation_failure`.
  Malformed/non-event/scan failures are excluded.
- `events_with_changes` (int, required): events with at least one `changes`
  entry (coverage-only `event_result` records are not counted here).
- `baseline_rules`, `candidate_rules` (int, required): compiled effective rule
  counts.
- `baseline_enforce_eligible_rules`, `candidate_enforce_eligible_rules` (int,
  required): compiled rules that declare `enforce: true` and are eligible for
  the live enforce path. This catalog count does not prove any event was
  blocked; the live path also checks mode and shell-enforcement-safety.
- `baseline_matches`, `candidate_matches` (int, required): total observed match
  identities across compared events, including identities with
  `finding: false, enforcement_eligible: true`. Matches per event can exceed the
  number of rules because several rules can match one event and sequence
  completions add matches.
- `baseline_findings`, `candidate_findings` (int, required): total matches with
  `finding: true` across compared events. Sequence finding quotas can make this
  smaller than the match count.
- `unchanged_matches` (int, required): identities observed on both sides with
  identical version, severity, finding, and enforcement state.
- `matches_added`, `matches_removed` (int, required): count of identities added
  or removed.
- `findings_added`, `findings_removed` (int, required): count of finding
  additions/removals across identities, including transitions from enforcement-
  only matches.
- `enforcement_added`, `enforcement_removed` (int, required): count of
  enforcement-eligibility additions/removals across identities.
- `version_changes`, `severity_changes` (int, required): count of identity
  attribute changes.
- `catalog` (object, required): counts of catalog rules added, removed, and
  changed (any catalog change kind on a rule present on both sides).
- `coverage` (object, required):
  - `baseline_shell_parse` / `candidate_shell_parse` (object, required):
    `ok`, `degraded`, `unusable` event counts for each side.
  - `baseline_sequence_tracker_active` / `candidate_sequence_tracker_active`
    (bool, required): whether each side's catalog contains sequence rules.
  - `regressions`, `improvements` (int, required): counts of events whose
    shell-parse coverage regressed or improved.
- `gates` (array, optional): present only when at least one `--fail-on` gate
  was requested; deduplicated and listed in canonical order: `new-finding`,
  `removed-finding`, `enforcement-expansion`, `severity-increase`,
  `coverage-degraded`. Gate outcomes are relative; they do not imply
  `evaluation == "complete"`.
  - `gate` (string enum, required)
  - `outcome` (string enum, required): `passed`, `failed`, or `unchecked`.
  - `violations` (int, required): number of observed changes triggering the
    gate; counts observed before a later line stopped the run, but outcome is
    `unchecked` on a partial run.
- `stopped_at` (object, optional): present only when `status == "partial"`.
  - `fixture_line` (int, required): line that stopped the run (next unread line
    for a scanner error).
  - `reason` (string enum, required): `malformed_input` or
    `evaluation_failure`; mirrors the stopping `event_result.status`.
- `numbat_version` (string, required): running binary version string.
- `record_schema` (string, required): current event/finding wire schema version
  (`model.SchemaVersion`), independent of `schema_version` above.

## Gate derivation

- `new-finding` counts changes containing `match_added` or `finding_added`.
- `removed-finding` counts changes containing `match_removed` or
  `finding_removed`.
- `enforcement-expansion` counts changes containing `enforcement_added`.
- `severity-increase` counts `severity_changed` changes where candidate
  severity ranks higher than baseline (`info` < `low` < `medium` < `high` <
  `critical`). Lowering severity is reported but never counts.
- `coverage-degraded` counts events with coverage `change: "regressed"` (the
  candidate's shell-parse coverage is worse than the baseline's). It is
  relative: equal `degraded` or `unusable` coverage on both sides does not fail
  this gate. Absolute judgment is reported by `summary.evaluation`; consumers
  requiring complete shell analysis should check that field.

Each change contributes at most once per gate. On a partial run gates are
`unchecked` regardless of earlier observed violations; no pass or fail is
proven.

## Compatibility

A future `rules-compare-result.v2` will change `schema_version`. Additive fields
inside a version (new optional keys, documented enum extensions) do not bump the
major version; consumers must ignore unknown keys and treat unknown enum values
as an unrecognized class, never as `completed`, `passed`, or a clean no-change
result. Existing `rules-test-result.v1`, the `0.5.0` wire schema, redaction,
content capture, rule loading, and enforcement defaults are unchanged by this
stream.
