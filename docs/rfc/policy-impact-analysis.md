# RFC: Policy impact analysis (`numbat rules compare`)

Status: **proposed / unapproved upstream**. This RFC records the design used
for a local implementation and is not an accepted upstream decision. No
upstream issue, pull request, or release accompanies it.

## Motivation

Operators evolve Numbat rule files and need to know what a policy change does
before it reaches endpoints. Existing `rules test` answers whether a fixture
matches an assertion for one policy; it does not compare two effective catalogs
on the same corpus, preserve a stable finding identity across rule version or
severity changes, account for sequence state and shell-parse coverage
uncertainty, or support opt-in CI regression gates. The result is manual diffing
of two `rules test --json` streams, which is error-prone around version bumps,
quota-suppressed sequence enforcement matches, and coverage regressions.

## Goals

- Compare a baseline and candidate effective catalog (built-in plus operator
  rules, with same-id replacement and `enabled: false` semantics identical to
  existing rule loading) over one explicit NDJSON event fixture.
- Reuse the existing CEL evaluator and sequence tracker with fully isolated
  per-side evaluator and tracker state. Do not introduce a parallel policy
  engine, a new module, dependencies, cgo, backend, cloud component, or
  mandatory AI.
- Report catalog differences (including a structural definition fingerprint
  for expression/sequence edits, not a semantic-equivalence proof), per-event
  match/finding/enforcement/attribute changes under stable identity, and
  coverage uncertainty (shell-parse degradation, tracker activation, malformed
  input, evaluator failures, sequence state, quotas, partial streams).
- Emit deterministic operator text and a versioned machine-readable NDJSON
  stream (`rules-compare-result.v1`) without changing `rules-test-result.v1`.
- Offer minimal, explicit opt-in CI gates with distinct exit codes.
- Preserve all existing contracts: `0.5.0` wire schema, enforcement defaults
  (all shipped rules monitor-only), redaction, content capture, rule loading,
  read-only inputs, and the rule that captured commands are never executed.
- Bound memory with line streaming and a 64 MiB line cap; validate untrusted
  input and never auto-discover private agent histories.

## Non-goals

- Proving host enforcement decisions or describing offline eligibility as
  "blocked". Offline eligibility mirrors the live rule gates, including
  shell-safety, and nothing more.
- Automatically finding, collecting, or uploading a corpus. The caller supplies
  `--fixture` explicitly.
- Cross-event/global diff of findings by upstream `finding_id` (which hashes
  rule version and would turn a version bump into remove+add).
- Changing any existing command's output, exit codes, or enforcement behavior.
- Storing state, serving an API, or contacting a network.

## Design

### CLI

`numbat rules compare --fixture FILE` with `--baseline-rules-dir`,
`--baseline-no-builtin-rules`, `--candidate-rules-dir`,
`--candidate-no-builtin-rules`, repeatable `--fail-on GATE`, and `--json`.
Both sides load rules through the existing loader/compiler path. Exit codes:
`0` completed gates passed/none, `1` completed gate failed, `2` usage/config/
fixture-open/rule-load error before the stream, `3` indeterminate/partial,
`4` handled stdout delivery failure. `rules test` keeps its existing exit codes
and stream contract.

### Core package

`internal/policyimpact` is a core package (no dependency on forensics,
monitoring, or storage packages) with a pure `Compare(io.Reader, *rule.Engine,
*rule.Engine, Options, Sink) (Summary, error)` function. It performs no file,
network, clock, or environment access. The CLI owns flags, fixture opening,
rule loading, and output delivery. Engine inspection is additive:
`rule.CatalogRule` and `Engine.Catalog()` return a read-only metadata snapshot,
including a deterministic structural `DefinitionFingerprint` (length-prefixed
SHA-256 over effective expressions/steps/window/cap/tags/deny message) that
detects definition edits without exposing source or adding a second compiler.
The digest is not a confidentiality mechanism for secrets embedded in rule
expressions, and it is not a semantic-equivalence proof.

### Semantics

- Identity: `(fixture_line, event_id, rule_id, via)` where `via` is `engine` or
  `sequence`. Version, severity, finding, and enforcement eligibility are
  attributes.
- Per side: one compiled engine and, when sequence rules exist, one tracker with
  `sequence.DefaultConfig()`. Per event, `EvalDetailed` supplies single-event
  matches, diagnostics, and per-rule errors; one `Observe` supplies sequence
  findings (quota-limited) and independent enforcement matches (uncapped).
- Enforcement-only sequence matches create an identity with `finding: false,
  enforcement_eligible: true`. Shell-parse diagnostics map to `ok`, `degraded`,
  or `unusable` exactly as in `rules-test-result.v1`; other tracker errors are
  evaluator failures.
- Input: bare events or `record_type: "event"` accepted; other non-empty
  `record_type` rejected as `non_event_record`. Decode/validation/non-event/
  scan/evaluator/sequence failures stop immediately with a partial summary and
  `unchecked` gates; they are never silently skipped. Duplicate event ids are
  compared per fixture line, while the tracker retains its existing
  duplicate-id suppression within a partition. Missing event ids fail
  validation.
- Coverage: per-event per-side `shell_parse` and `sequence_tracker_active`;
  candidate worse than baseline is a regression, better is an improvement.
  `coverage-degraded` stays relative, while summary `evaluation`
  (`complete`/`degraded`/`incomplete`/`indeterminate`) distinguishes absolute
  coverage reliability so equally degraded or unusable policies are not
  misread as reliable even though no regression occurred.
- Gates: `new-finding`, `removed-finding`, `enforcement-expansion`,
  `severity-increase`, `coverage-degraded`, evaluated only on observed event
  changes. Catalog-only differences are reported, not gated. A passing gate
  outcome is not a claim of complete coverage.
- Output: catalog changes sorted by rule id first, then changed/coverage/error
  events in fixture order, then one terminal summary. Text mirrors JSON.
  Memory is bounded by the scanner line buffer (64 MiB cap), catalog size, and
  two bounded trackers; no per-event accumulation.

## Alternatives considered

1. **Post-process two `rules test --json` streams.** No core changes, but loses
   per-rule evaluator-error attribution across sides, duplicates sequence
   tracker semantics in a script, cannot stream without buffering, and has no
   explicit vocabulary for coverage regression or attribute changes. Rejected.
2. **Add comparison flags to `rules test`.** Would overload its assertion and
   exit-code contract (`1` for partial or failed assertion) and complicate
   `rules-test-result.v1` compatibility. Rejected in favor of a separate
   subcommand and stream.
3. **Extend the wire record schema.** The comparison is a CLI-adjacent
   direct-evaluator surface, not a record emitted by scan/collect/hook.
   Changing `0.5.0` would be unjustified. Rejected.
4. **A general replay simulator** (mutating streams, time travel). Larger scope,
   more risk to enforcement semantics, and not needed for policy comparison.
   Deferred.

## Compatibility and security

`rules-test-result.v1`, wire schema `0.5.0`, rule loading, redaction, content
capture, and enforcement defaults are unchanged. Output carries metadata only
(no commands, paths, previews, or secrets). Inputs are read-only, no network or
telemetry is used, and captured commands are never executed. Exported event
records are already redacted and can under-report content-dependent rules;
documented as a qualification.

## Testing and rollout

Unit tests cover catalog/event changes, gates, coverage, malformed/non-event
input, limits, evaluator/sequence failures, delivery failures, and determinism.
CLI tests cover flags, help, exit codes, write failure, redaction, input
immutability, and a differential oracle against independent `rules test
--json` runs. A fuzz target checks no-panic/determinism. Benchmarks cover
1k–1M event fixtures. The synthetic demo workflow fails gates then passes after
correction. Adoption is opt-in: teams add a `--fail-on` list to their own CI
with their own checked-in or generated corpus. Upstream acceptance would require
maintainer review of the RFC, schema contract, gate naming, and exit-code
mapping.
