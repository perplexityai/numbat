package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/perplexityai/numbat/internal/policyimpact"
	"github.com/perplexityai/numbat/internal/version"
)

// runRulesCompare implements `numbat rules compare`: an offline, deterministic
// baseline-vs-candidate policy impact comparison over one explicit NDJSON
// event fixture. It reuses the existing rule loader, evaluator, and sequence
// tracker (one isolated engine and tracker per side) and never scans agent
// artifacts, executes captured commands, changes enforcement defaults, or
// modifies its input.
//
// Exit codes are distinct from `rules test`: 0 completed and gates passed (or
// none requested), 1 completed with a failed gate, 2 usage/configuration/load
// error before the stream starts, 3 indeterminate/partial comparison, and 4
// handled stdout delivery failure.
func runRulesCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fixture := fs.String("fixture", "", "path to an NDJSON file of events to compare (required)")
	jsonOut := fs.Bool("json", false, "emit a machine-readable NDJSON comparison stream (schema rules-compare-result.v1) instead of text")
	var baseline, candidate prefixedRuleFlags
	baseline.register(fs, "baseline")
	candidate.register(fs, "candidate")
	var gateNames multiFlag
	fs.Var(&gateNames, "fail-on", "regression gate to enforce; repeatable (new-finding, removed-finding, enforcement-expansion, severity-increase, coverage-degraded)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: numbat rules compare --fixture FILE [--baseline-rules-dir DIR ...] [--baseline-no-builtin-rules] [--candidate-rules-dir DIR ...] [--candidate-no-builtin-rules] [--fail-on GATE ...] [--json]")
		fmt.Fprintln(stderr, "\nCompare a baseline and candidate policy over fixture events without scanning artifacts.")
		fmt.Fprintln(stderr, "Exit codes: 0 gates passed (or none requested), 1 gate failed, 2 usage/config error, 3 indeterminate, 4 output delivery failure.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "rules compare: unexpected argument %q; pass the events file with --fixture\n", fs.Arg(0))
		return 2
	}
	if *fixture == "" {
		fmt.Fprintln(stderr, "rules compare: --fixture is required")
		return 2
	}
	var gates []policyimpact.Gate
	seenGates := map[policyimpact.Gate]bool{}
	for _, name := range gateNames {
		gate, ok := policyimpact.ParseGate(name)
		if !ok {
			fmt.Fprintf(stderr, "rules compare: unknown --fail-on gate %q; want one of new-finding, removed-finding, enforcement-expansion, severity-increase, coverage-degraded\n", name)
			return 2
		}
		if !seenGates[gate] {
			seenGates[gate] = true
			gates = append(gates, gate)
		}
	}

	f, err := os.Open(*fixture)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	defer f.Close()

	baselineEng, err := buildEngine(baseline.dirs, baseline.noBuiltin)
	if err != nil {
		fmt.Fprintln(stderr, "baseline: "+err.Error())
		return 2
	}
	candidateEng, err := buildEngine(candidate.dirs, candidate.noBuiltin)
	if err != nil {
		fmt.Fprintln(stderr, "candidate: "+err.Error())
		return 2
	}

	var sink policyimpact.Sink
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		sink = &compareJSONSink{enc: enc}
	} else {
		header := fmt.Sprintf("policy impact: baseline=%d rules (%d sequence, %d enforce-eligible), candidate=%d rules (%d sequence, %d enforce-eligible)\n",
			baselineEng.Len(), len(baselineEng.SequenceRules()), baselineEng.CountEnforceEligibleRules(),
			candidateEng.Len(), len(candidateEng.SequenceRules()), candidateEng.CountEnforceEligibleRules())
		if _, err := io.WriteString(stdout, header); err != nil {
			fmt.Fprintln(stderr, "write rules-compare-result:", err.Error())
			return 4
		}
		sink = &compareTextSink{w: stdout}
	}

	summary, err := policyimpact.Compare(f, baselineEng, candidateEng, policyimpact.Options{
		Gates:         gates,
		NumbatVersion: version.String(),
	}, sink)
	if err != nil {
		var sinkErr *policyimpact.SinkError
		if errors.As(err, &sinkErr) {
			fmt.Fprintln(stderr, "write rules-compare-result:", sinkErr.Error())
			return 4
		}
		fmt.Fprintln(stderr, err.Error())
		return 2
	}

	if *jsonOut {
		if err := sink.(*compareJSONSink).enc.Encode(summary); err != nil {
			fmt.Fprintln(stderr, "write rules-compare-result:", err.Error())
			return 4
		}
	} else {
		if err := writeCompareSummaryText(stdout, summary); err != nil {
			fmt.Fprintln(stderr, "write rules-compare-result:", err.Error())
			return 4
		}
	}

	if summary.Status != policyimpact.StatusCompleted {
		return 3
	}
	if summary.GateOutcome == policyimpact.GateOutcomeFailed {
		return 1
	}
	return 0
}

// prefixedRuleFlags reuses ruleFlags semantics with baseline-/candidate-
// prefixed flag names so each side loads rules identically to rules check/list/test.
type prefixedRuleFlags struct {
	dirs      multiFlag
	noBuiltin bool
}

func (f *prefixedRuleFlags) register(fs *flag.FlagSet, prefix string) {
	fs.Var(&f.dirs, prefix+"-rules-dir", prefix+" policy: directory of operator YAML rules to add or replace by id (repeatable)")
	fs.BoolVar(&f.noBuiltin, prefix+"-no-builtin-rules", false, prefix+" policy: skip embedded built-in rules and load only --"+prefix+"-rules-dir rules")
}

type compareJSONSink struct {
	enc *json.Encoder
}

func (s *compareJSONSink) CatalogChange(change policyimpact.CatalogChange) error {
	return s.enc.Encode(change)
}

func (s *compareJSONSink) Event(result policyimpact.EventResult) error {
	return s.enc.Encode(result)
}

type compareTextSink struct {
	w io.Writer
}

// textSafe keeps echoed identifiers, versions, and diagnostics on one line and
// visually unambiguous in human-readable output. Fixture events and rule
// metadata can contain control, line-separator, bidi-format, or other
// non-printable characters; JSON output already escapes them, so text mode
// quotes any value containing such a rune instead of echoing it raw.
func textSafe(value string) string {
	if !strings.ContainsFunc(value, func(r rune) bool {
		return !unicode.IsPrint(r)
	}) {
		return value
	}
	return strconv.Quote(value)
}

func (s *compareTextSink) CatalogChange(change policyimpact.CatalogChange) error {
	_, err := fmt.Fprintf(s.w, "catalog %s changes=%s baseline=[%s] candidate=[%s]\n",
		textSafe(change.RuleID),
		strings.Join(change.Changes, ","),
		formatCatalogEntry(change.Baseline),
		formatCatalogEntry(change.Candidate),
	)
	return err
}

func (s *compareTextSink) Event(result policyimpact.EventResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "event line=%d", result.FixtureLine)
	if result.EventID != "" {
		fmt.Fprintf(&b, " event_id=%s", textSafe(result.EventID))
	}
	fmt.Fprintf(&b, " status=%s", result.Status)
	if result.Coverage != nil {
		fmt.Fprintf(&b, " shell_parse=%s->%s", result.Coverage.Baseline.ShellParse, result.Coverage.Candidate.ShellParse)
		if result.Coverage.Change != "" {
			fmt.Fprintf(&b, " coverage_change=%s", result.Coverage.Change)
		}
	}
	b.WriteByte('\n')
	for _, change := range result.Changes {
		fmt.Fprintf(&b, "  rule=%s via=%s changes=%s baseline=[%s] candidate=[%s]\n",
			textSafe(change.RuleID),
			change.Via,
			strings.Join(change.Changes, ","),
			formatMatchState(change.Baseline),
			formatMatchState(change.Candidate),
		)
	}
	for _, e := range result.BaselineEvaluatorErrors {
		fmt.Fprintf(&b, "  baseline_error rule=%s message=%s\n", textSafe(e.RuleID), textSafe(e.Message))
	}
	for _, e := range result.CandidateEvaluatorErrors {
		fmt.Fprintf(&b, "  candidate_error rule=%s message=%s\n", textSafe(e.RuleID), textSafe(e.Message))
	}
	if result.Error != nil {
		fmt.Fprintf(&b, "  error kind=%s message=%s\n", result.Error.Kind, textSafe(result.Error.Message))
	}
	_, err := io.WriteString(s.w, b.String())
	return err
}

func formatCatalogEntry(entry *policyimpact.CatalogEntry) string {
	if entry == nil {
		return "-"
	}
	fingerprint := entry.DefinitionFingerprint
	if len(fingerprint) > 12 {
		fingerprint = fingerprint[:12]
	}
	return fmt.Sprintf("v=%s sev=%s enforce_eligible=%t mode=%s def=%s",
		textSafe(entry.RuleVersion), textSafe(entry.Severity), entry.EnforceEligible, entry.Mode, textSafe(fingerprint))
}

func formatMatchState(state *policyimpact.MatchState) string {
	if state == nil {
		return "-"
	}
	return fmt.Sprintf("v=%s sev=%s finding=%t enforcement_eligible=%t",
		textSafe(state.RuleVersion), textSafe(state.Severity), state.Finding, state.EnforcementEligible)
}

func writeCompareSummaryText(w io.Writer, s policyimpact.Summary) error {
	var b strings.Builder
	fmt.Fprintf(&b, "policy impact summary: status=%s evaluation=%s gate_outcome=%s\n", s.Status, s.Evaluation, s.GateOutcome)
	fmt.Fprintf(&b, "events compared=%d changed=%d\n", s.EventsCompared, s.EventsWithChanges)
	fmt.Fprintf(&b, "catalog added=%d removed=%d changed=%d\n", s.Catalog.Added, s.Catalog.Removed, s.Catalog.Changed)
	fmt.Fprintf(&b, "matches baseline=%d candidate=%d unchanged=%d\n", s.BaselineMatches, s.CandidateMatches, s.UnchangedMatches)
	fmt.Fprintf(&b, "findings baseline=%d candidate=%d\n", s.BaselineFindings, s.CandidateFindings)
	fmt.Fprintf(&b, "deltas matches_added=%d matches_removed=%d findings_added=%d findings_removed=%d enforcement_added=%d enforcement_removed=%d version_changes=%d severity_changes=%d\n",
		s.MatchesAdded, s.MatchesRemoved, s.FindingsAdded, s.FindingsRemoved,
		s.EnforcementAdded, s.EnforcementRemoved, s.VersionChanges, s.SeverityChanges)
	fmt.Fprintf(&b, "coverage baseline[ok=%d degraded=%d unusable=%d] candidate[ok=%d degraded=%d unusable=%d] regressions=%d improvements=%d sequence_tracker_active=baseline:%t/candidate:%t\n",
		s.Coverage.BaselineShellParse.OK, s.Coverage.BaselineShellParse.Degraded, s.Coverage.BaselineShellParse.Unusable,
		s.Coverage.CandidateShellParse.OK, s.Coverage.CandidateShellParse.Degraded, s.Coverage.CandidateShellParse.Unusable,
		s.Coverage.Regressions, s.Coverage.Improvements,
		s.Coverage.BaselineSequenceTrackerActive, s.Coverage.CandidateSequenceTrackerActive)
	switch s.Evaluation {
	case policyimpact.EvaluationDegraded:
		b.WriteString("coverage_note shell analysis was degraded on at least one side; shell-dependent matches may be incomplete\n")
	case policyimpact.EvaluationIncomplete:
		b.WriteString("coverage_note shell analysis was unusable on at least one side; shell-dependent rules were not fully evaluated\n")
	case policyimpact.EvaluationIndeterminate:
		b.WriteString("coverage_note comparison stopped before completion; result is indeterminate\n")
	}
	if len(s.Gates) > 0 {
		parts := make([]string, 0, len(s.Gates))
		for _, gate := range s.Gates {
			parts = append(parts, fmt.Sprintf("%s=%s(%d)", gate.Gate, gate.Outcome, gate.Violations))
		}
		fmt.Fprintf(&b, "gates %s\n", strings.Join(parts, " "))
	}
	if s.StoppedAt != nil {
		fmt.Fprintf(&b, "stopped_at line=%d reason=%s\n", s.StoppedAt.FixtureLine, s.StoppedAt.Reason)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
