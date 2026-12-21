# 75-second operator walkthrough (recording/runbook)

This is a timed, reproducible walkthrough of `numbat rules compare` using the
synthetic fixture in this directory. The commands themselves finish in under a
second; the 60–90 second budget is for a presenter or screen recording that
shows the policy/fixture files, runs each step, and reads the gate result. No
network, real agent history, or real secret is used. All paths are relative to
the repository root after a clean checkout.

Build once (allow ~10 seconds on a warm Go cache):

```sh
go build -buildvcs=false -o ./numbat ./cmd/numbat
```

The fixture has four events: line 1 reads `/workspace/synthetic/.env`
(baseline `example.dotenv_read` finding), line 2 pipes a download to `sh`
(baseline `example.curl_pipe_shell` finding), line 3 is benign `ls`, and line 4
uploads `report.txt` with `curl -X POST` (the benign report upload used by the
proposed over-broad rule). Baseline rules are in `baseline/rules/`; the
proposed over-broad rule is in `candidate/rules/`; the accidental detection
regression is in `regression/rules/`; the corrected policy is in
`corrected/rules/`.

| Time | Step | Commands and expected result |
| --- | --- | --- |
| 0–10s | Show inputs | `sed -n '1,4p' examples/policy-impact/fixture/events.ndjson` and `ls examples/policy-impact/{baseline,candidate,regression,corrected}/rules`. Point out the shared fixture and synthetic `example.invalid` endpoint. |
| 10–22s | Baseline vs baseline | `./numbat rules compare --fixture examples/policy-impact/fixture/events.ndjson --baseline-no-builtin-rules --baseline-rules-dir examples/policy-impact/baseline/rules --candidate-no-builtin-rules --candidate-rules-dir examples/policy-impact/baseline/rules --fail-on new-finding --fail-on removed-finding --fail-on enforcement-expansion` → `status=completed evaluation=complete gate_outcome=passed`, 4 compared, 2 unchanged, all gates passed, exit `0`. |
| 22–40s | Proposed over-broad change fails CI | Same command with `--candidate-rules-dir examples/policy-impact/candidate/rules` → catalog `example.curl_upload rule_added`, line 4 `match_added,finding_added,enforcement_added`, gates `new-finding=failed(1)` and `enforcement-expansion=failed(1)`, exit `1`. In CI the workflow prints `policy impact gate failed` and stops the change. |
| 40–55s | Detection regression is caught | Same command with `--candidate-rules-dir examples/policy-impact/regression/rules` → catalog shows `example.dotenv_read` `rule_version_changed,rule_definition_changed`, line 1 `match_removed,finding_removed`, gate `removed-finding=failed(1)`, exit `1`. This is the opposite failure mode: a narrowing silently loses a real detection. |
| 55–70s | Corrected policy passes with evidence | `./numbat rules compare --json --fixture examples/policy-impact/fixture/events.ndjson --baseline-no-builtin-rules --baseline-rules-dir examples/policy-impact/baseline/rules --candidate-no-builtin-rules --candidate-rules-dir examples/policy-impact/corrected/rules --fail-on new-finding --fail-on removed-finding --fail-on enforcement-expansion` → exit `0`; catalog reports `example.curl_upload rule_added` and `example.dotenv_read rule_version_changed`; line 1 reports only `rule_version_changed` on the existing identity; all three gates passed; `summary.evaluation == "complete"`. |
| 70–80s | Machine-readable contract and CI | Point to `docs/schema/rules-compare-result.v1.md` and `docs/policy-impact.md`: require the terminal `summary`, treat exit `1` as a gate result, exit `3`/`partial` as indeterminate, exit `4` as delivery failure, and check `summary.evaluation == "complete"` when shell coverage must be reliable. Optional: run `bash examples/policy-impact/demo.sh ./numbat` to reproduce all five steps and their CI verdicts in one command. |

Exact expected exit codes for `bash examples/policy-impact/demo.sh ./numbat`
are `0, 1, 1, 1, 0` (baseline, over-broad, regression, over-broad JSON,
corrected JSON). The script itself exits `0` after printing all verdicts.
