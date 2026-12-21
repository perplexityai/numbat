#!/usr/bin/env bash
# Synthetic, offline demo for `numbat rules compare`. Run from the repository
# root after building the binary: bash examples/policy-impact/demo.sh [NUMBAT].
set -u

NUMBAT="${1:-./numbat}"
DIR="examples/policy-impact"
FIXTURE="$DIR/fixture/events.ndjson"

echo "== 1. Baseline equals candidate: gates pass (exit 0) =="
"$NUMBAT" rules compare \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/baseline/rules" \
  --fail-on new-finding --fail-on enforcement-expansion
echo "exit=$?"

echo
echo "== 2. Over-broad candidate: gates fail (exit 1) =="
"$NUMBAT" rules compare \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/candidate/rules" \
  --fail-on new-finding --fail-on enforcement-expansion
echo "exit=$?"

echo
echo "== 3. Same failure as machine-readable NDJSON evidence (exit 1) =="
"$NUMBAT" rules compare --json \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/candidate/rules" \
  --fail-on new-finding --fail-on enforcement-expansion
echo "exit=$?"

echo
echo "== 4. Corrected candidate: same gates pass with JSON evidence (exit 0) =="
"$NUMBAT" rules compare --json \
  --fixture "$FIXTURE" \
  --baseline-no-builtin-rules --baseline-rules-dir "$DIR/baseline/rules" \
  --candidate-no-builtin-rules --candidate-rules-dir "$DIR/corrected/rules" \
  --fail-on new-finding --fail-on enforcement-expansion
echo "exit=$?"
