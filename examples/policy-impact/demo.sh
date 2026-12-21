#!/usr/bin/env bash
# Synthetic, offline demo for `numbat rules compare`. Run from the repository
# root after building the binary: bash examples/policy-impact/demo.sh [NUMBAT].
set -u

NUMBAT="${1:-./numbat}"
DIR="examples/policy-impact"
FIXTURE="$DIR/fixture/events.ndjson"
GATES=(--fail-on new-finding --fail-on removed-finding --fail-on enforcement-expansion)

ci_verdict() {
  local code="$1"
  case "$code" in
    0) echo "ci: pass (exit 0)" ;;
    1) echo "ci: policy impact gate failed (exit 1)" ;;
    3) echo "ci: comparison was indeterminate (exit 3)" ;;
    *) echo "ci: command error (exit $code)" ;;
  esac
}

echo "== 1. Baseline equals candidate: gates pass (exit 0) =="
"$NUMBAT" rules compare \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/baseline/rules" \
  "${GATES[@]}"
code=$?
ci_verdict "$code"
echo "exit=$code"

echo
echo "== 2. Over-broad candidate: new-finding + enforcement-expansion fail (exit 1) =="
"$NUMBAT" rules compare \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/candidate/rules" \
  "${GATES[@]}"
code=$?
ci_verdict "$code"
echo "exit=$code"

echo
echo "== 3. Narrowed candidate: removed-finding detects a detection regression (exit 1) =="
"$NUMBAT" rules compare \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/regression/rules" \
  "${GATES[@]}"
code=$?
ci_verdict "$code"
echo "exit=$code"

echo
echo "== 4. Over-broad candidate as machine-readable NDJSON evidence (exit 1) =="
"$NUMBAT" rules compare --json \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/candidate/rules" \
  "${GATES[@]}"
code=$?
ci_verdict "$code"
echo "exit=$code"

echo
echo "== 5. Corrected candidate: same gates pass with JSON evidence (exit 0) =="
"$NUMBAT" rules compare --json \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/corrected/rules" \
  "${GATES[@]}"
code=$?
ci_verdict "$code"
echo "exit=$code"
