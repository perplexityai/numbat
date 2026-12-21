# Policy impact demo (synthetic)

This directory is a self-contained, offline, synthetic demonstration of
`numbat rules compare`. It contains no real agent history, secrets, or network
endpoints; the fixture uses reserved `example.invalid` URLs and fake paths.

Files:

- `baseline/rules/`: the baseline policy (two operator rules).
- `candidate/rules/`: an over-broad new `example.curl_upload` rule that flags
  the benign report upload in the fixture.
- `regression/rules/`: `example.dotenv_read` narrowed by mistake so the `.env`
  read on line 1 is no longer detected, demonstrating `removed-finding`.
- `corrected/rules/`: the new rule narrowed to `.env` uploads, plus a version
  bump on `example.dotenv_read` to show stable identity.
- `fixture/events.ndjson`: four synthetic normalized events.
- `demo.sh`: runs the text and JSON comparisons and prints their exit codes and
  machine-readable NDJSON evidence.
- `WALKTHROUGH.md`: a timed 60–90 second operator/recording walkthrough with
  exact commands, expected output and exit codes.
- `ci/policy-impact.yml`: example opt-in CI gate workflow snippet.

Build the binary and run from the repository root:

```sh
go build -buildvcs=false -o ./numbat ./cmd/numbat
bash examples/policy-impact/demo.sh ./numbat
```

Expected outcomes:

1. Baseline vs baseline: exit `0`, `evaluation=complete`, no event changes.
2. Baseline vs candidate (text): exit `1` with `new-finding` and
   `enforcement-expansion` failed; the report shows `example.curl_upload`
   added on fixture line 4 and one catalog change with its definition
   fingerprint.
3. Baseline vs regression (text): exit `1` with `removed-finding` failed;
   line 1 reports `match_removed,finding_removed` for `example.dotenv_read`
   and the catalog reports `rule_version_changed,rule_definition_changed`.
4. Baseline vs candidate (`--json`): exit `1`; the stream contains one
   `catalog_change` for `example.curl_upload`, one `event_result` for line 4
   with `match_added,finding_added,enforcement_added`, and a terminal summary
   with `evaluation: "complete"` and `new-finding`/`enforcement-expansion`
   failed (one violation each).
5. Baseline vs corrected (`--json`): exit `0`; all three gates pass even
   though the catalog reports the new rule and the `example.dotenv_read`
   version change, and line 1 reports the stable-identity
   `rule_version_changed` attribute change. Catalog and attribute changes are
   reported but only observed event/finding/enforcement/coverage regressions
   trigger gates.

In every step the script prints a CI-style verdict derived from the exit code
(`ci: pass` for 0, `ci: policy impact gate failed` for 1). Each NDJSON stream
starts with `catalog_change` records (sorted by rule id),
then only changed `event_result` records in fixture order, and ends with
exactly one `summary` record (`schema_version: rules-compare-result.v1`). The
text output mirrors the same information for operators.

For a timed 60–90 second presenter/recording run through the same files and
commands, see [`WALKTHROUGH.md`](WALKTHROUGH.md).

Use `--json` in CI and inspect the terminal `summary` record rather than
relying on the exit code alone. Require `summary.evaluation == "complete"` if
shell-analysis coverage must be reliable; `coverage-degraded` is relative to
the baseline. Exit `3` means the comparison was indeterminate (malformed/
non-event input, oversized line, or evaluator failure); exit `4` means stdout
delivery failed. See [`docs/policy-impact.md`](../../docs/policy-impact.md) and
[`docs/schema/rules-compare-result.v1.md`](../../docs/schema/rules-compare-result.v1.md).
