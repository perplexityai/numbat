# Policy impact demo (synthetic)

This directory is a self-contained, offline, synthetic demonstration of
`numbat rules compare`. It contains no real agent history, secrets, or network
endpoints; the fixture uses reserved `example.invalid` URLs and fake paths.

Files:

- `baseline/rules/`: the baseline policy (two operator rules).
- `candidate/rules/`: an over-broad new `example.curl_upload` rule that flags
  the benign report upload in the fixture.
- `corrected/rules/`: the same new rule narrowed to `.env` uploads, plus a
  version bump on `example.dotenv_read` to show stable identity.
- `fixture/events.ndjson`: four synthetic normalized events.
- `demo.sh`: runs the text and JSON comparisons and prints their exit codes and
  machine-readable NDJSON evidence.
- `ci/policy-impact.yml`: example opt-in CI gate workflow snippet.

Build the binary and run from the repository root:

```sh
go build -buildvcs=false -o ./numbat ./cmd/numbat
bash examples/policy-impact/demo.sh ./numbat
```

Expected outcomes:

1. Baseline vs baseline: exit `0`, no event changes.
2. Baseline vs candidate (text): exit `1` with `new-finding` and
   `enforcement-expansion` failed; the report shows `example.curl_upload`
   added on fixture line 4 and one catalog change with its definition
   fingerprint.
3. Baseline vs candidate (`--json`): exit `1`; the stream contains one
   `catalog_change` for `example.curl_upload`, one `event_result` for line 4
   with `match_added,finding_added,enforcement_added`, and a terminal summary
   with `evaluation: "complete"` and both gates `failed` (one violation each).
4. Baseline vs corrected (`--json`): exit `0`; the gates pass even though the
   catalog reports the new rule and the `example.dotenv_read` version change,
   and line 1 reports the stable-identity `rule_version_changed` attribute
   change. Catalog and attribute changes are reported but only observed
   event/finding/enforcement/coverage regressions trigger gates.

Each NDJSON stream starts with `catalog_change` records (sorted by rule id),
then only changed `event_result` records in fixture order, and ends with
exactly one `summary` record (`schema_version: rules-compare-result.v1`). The
text output mirrors the same information for operators.

Use `--json` in CI and inspect the terminal `summary` record rather than
relying on the exit code alone. Require `summary.evaluation == "complete"` if
shell-analysis coverage must be reliable; `coverage-degraded` is relative to
the baseline. Exit `3` means the comparison was indeterminate (malformed/
non-event input, oversized line, or evaluator failure); exit `4` means stdout
delivery failed. See [`docs/policy-impact.md`](../../docs/policy-impact.md) and
[`docs/schema/rules-compare-result.v1.md`](../../docs/schema/rules-compare-result.v1.md).
