package policyimpact

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/perplexityai/numbat/internal/model"
	"github.com/perplexityai/numbat/internal/rule"
)

func eventLineWithRecordType(t *testing.T, ev model.Event, recordType string) string {
	t.Helper()
	line := eventLine(t, ev)
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatalf("unmarshal synthetic event: %v", err)
	}
	obj["record_type"] = recordType
	obj["run_id"] = "run-synthetic"
	obj["endpoint"] = map[string]any{"hostname": "synthetic", "os": "linux"}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal synthetic record: %v", err)
	}
	return string(b)
}

func TestCompareMalformedJSONStopsAtLine(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	fixture := eventLine(t, cmdEvent("e1", "echo extra")) + "\n{not json\n" + eventLine(t, cmdEvent("e3", "echo extra")) + "\n"
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.Status != StatusPartial || summary.EventsCompared != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.StoppedAt == nil || summary.StoppedAt.FixtureLine != 2 || summary.StoppedAt.Reason != EventStatusMalformedInput {
		t.Fatalf("stopped_at = %+v", summary.StoppedAt)
	}
	if len(sink.events) != 2 {
		t.Fatalf("events = %+v", sink.events)
	}
	mal := sink.events[1]
	if mal.FixtureLine != 2 || mal.Status != EventStatusMalformedInput || mal.Error == nil || mal.Error.Kind != ErrorKindDecode {
		t.Fatalf("malformed = %+v", mal)
	}
	if !strings.Contains(mal.Error.Message, "fixture line 2") {
		t.Fatalf("message = %q", mal.Error.Message)
	}
}

func TestCompareInvalidEventsAndMissingFields(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))

	cases := []struct {
		name     string
		line     string
		wantID   string
		wantPart string
	}{
		{
			name:     "missing event_id",
			line:     `{"schema_version":"0.5.0","source_agent":"claude-code","source_type":"artifact","event_type":"command.exec","command":"echo extra","confidence":"high","evidence":{"artifact_type":"claude_jsonl","local_path":"/x","line":1}}`,
			wantPart: "empty event_id",
		},
		{
			name:     "bad schema version",
			line:     `{"schema_version":"9.9.9","event_id":"bad","source_agent":"claude-code","source_type":"artifact","event_type":"command.exec","command":"echo extra","confidence":"high","evidence":{"artifact_type":"claude_jsonl","local_path":"/x","line":1}}`,
			wantID:   "bad",
			wantPart: "invalid schema_version",
		},
		{
			name:     "invalid event type",
			line:     `{"schema_version":"0.5.0","event_id":"bad2","source_agent":"claude-code","source_type":"artifact","event_type":"nope","confidence":"high","evidence":{"artifact_type":"claude_jsonl","local_path":"/x","line":1}}`,
			wantID:   "bad2",
			wantPart: "unknown event_type",
		},
		{
			name:     "missing evidence artifact type",
			line:     `{"schema_version":"0.5.0","event_id":"bad3","source_agent":"claude-code","source_type":"artifact","event_type":"command.exec","command":"echo extra","confidence":"high","evidence":{}}`,
			wantID:   "bad3",
			wantPart: "empty evidence.artifact_type",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			summary, sink := runCompare(t, tc.line+"\n", base, cand, GateNewFinding)
			if summary.Status != StatusPartial || summary.StoppedAt == nil || summary.StoppedAt.Reason != EventStatusMalformedInput {
				t.Fatalf("summary = %+v", summary)
			}
			if len(sink.events) != 1 {
				t.Fatalf("events = %+v", sink.events)
			}
			ev := sink.events[0]
			if ev.Status != EventStatusMalformedInput || ev.Error == nil || ev.Error.Kind != ErrorKindValidate {
				t.Fatalf("event = %+v", ev)
			}
			if ev.EventID != tc.wantID {
				t.Fatalf("event_id = %q, want %q", ev.EventID, tc.wantID)
			}
			if !strings.Contains(ev.Error.Message, tc.wantPart) {
				t.Fatalf("message = %q, want substring %q", ev.Error.Message, tc.wantPart)
			}
		})
	}
}

func TestCompareRejectsNonEventRecords(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	recordTypes := []string{"finding", "enforcement", "indicator", "scan_summary", "diagnostic", "unknown"}
	for _, recordType := range recordTypes {
		t.Run(recordType, func(t *testing.T) {
			line := eventLineWithRecordType(t, cmdEvent("e1", "echo extra"), recordType)
			fixture := line + "\n" + eventLine(t, cmdEvent("e2", "echo extra")) + "\n"
			summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
			if summary.Status != StatusPartial || summary.EventsCompared != 0 || summary.StoppedAt == nil || summary.StoppedAt.FixtureLine != 1 {
				t.Fatalf("summary = %+v", summary)
			}
			if len(sink.events) != 1 {
				t.Fatalf("events = %+v", sink.events)
			}
			ev := sink.events[0]
			if ev.Status != EventStatusMalformedInput || ev.Error == nil || ev.Error.Kind != ErrorKindNonEvent {
				t.Fatalf("event = %+v", ev)
			}
			if !strings.Contains(ev.Error.Message, "only event records") {
				t.Fatalf("message = %q", ev.Error.Message)
			}
			if summary.GateOutcome != GateOutcomeUnchecked {
				t.Fatalf("gate_outcome = %q", summary.GateOutcome)
			}
		})
	}
}

func TestCompareAcceptsExportedEventRecordEnvelope(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	fixture := eventLineWithRecordType(t, cmdEvent("e1", "echo extra"), "event") + "\n"
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.Status != StatusCompleted || summary.EventsCompared != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.GateOutcome != GateOutcomeFailed || summary.FindingsAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 1 || sink.events[0].EventID != "e1" || sink.events[0].Status != EventStatusCompleted {
		t.Fatalf("events = %+v", sink.events)
	}
	// An explicit empty record_type is treated as absent (bare event).
	line := eventLine(t, cmdEvent("e2", "echo extra"))
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatal(err)
	}
	obj["record_type"] = ""
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	summary, _ = runCompare(t, string(b)+"\n", base, cand)
	if summary.Status != StatusCompleted || summary.GateOutcome != GateOutcomeNotRequested {
		t.Fatalf("empty record_type summary = %+v", summary)
	}
}

func TestCompareDuplicateEventIDsComparedPerLine(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.command == "echo extra"`})
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.command == "echo extra"`}, rule.Rule{ID: "extra.rule", Expr: `event.command == "echo extra"`})
	fixture := fixtureOf(t, cmdEvent("dup", "echo extra"), cmdEvent("dup", "echo extra"))
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.Status != StatusCompleted || summary.EventsCompared != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	// base.rule is unchanged on both lines; extra.rule is added on both lines.
	if summary.UnchangedMatches != 2 || summary.FindingsAdded != 2 || summary.MatchesAdded != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 2 {
		t.Fatalf("events = %+v", sink.events)
	}
	for i, ev := range sink.events {
		if ev.FixtureLine != i+1 || ev.EventID != "dup" || len(ev.Changes) != 1 || ev.Changes[0].RuleID != "extra.rule" {
			t.Fatalf("event[%d] = %+v", i, ev)
		}
	}
}

func TestCompareBlankLinesAndLineNumbers(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.command == "echo extra"`})
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.command == "echo extra"`}, rule.Rule{ID: "extra.rule", Expr: `event.command == "echo extra"`})
	fixture := "\n" + eventLine(t, cmdEvent("e1", "echo extra")) + "\n\n"
	summary, sink := runCompare(t, fixture, base, cand)
	if summary.Status != StatusCompleted || summary.EventsCompared != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 1 || sink.events[0].FixtureLine != 2 {
		t.Fatalf("events = %+v", sink.events)
	}
}

func TestCompareTruncatedFinalLine(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))

	// Valid final line without a trailing newline is evaluated normally.
	line := eventLine(t, cmdEvent("e1", "echo extra"))
	summary, _ := runCompare(t, line, base, cand)
	if summary.Status != StatusCompleted || summary.EventsCompared != 1 || summary.FindingsAdded != 1 {
		t.Fatalf("no-newline valid summary = %+v", summary)
	}

	// Truncated final JSON line stops as malformed input on that line.
	fixture := eventLine(t, cmdEvent("e1", "echo base")) + "\n" + `{"schema_version":"0.5.0","event_id":"e2"`
	summary, sink := runCompare(t, fixture, base, cand)
	if summary.Status != StatusPartial || summary.StoppedAt == nil || summary.StoppedAt.FixtureLine != 2 {
		t.Fatalf("truncated summary = %+v", summary)
	}
	if len(sink.events) != 1 || sink.events[0].FixtureLine != 2 || sink.events[0].Error == nil || sink.events[0].Error.Kind != ErrorKindDecode {
		t.Fatalf("truncated events = %+v", sink.events)
	}
}

func TestCompareOversizedLineReportsScanFailure(t *testing.T) {
	if testing.Short() {
		t.Skip("64 MiB scanner-bound test skipped in -short mode")
	}
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	reader := &repeatReader{remaining: MaxFixtureLine + 1, b: 'a'}
	summary, err := Compare(reader, base, cand, Options{Gates: []Gate{GateNewFinding}}, nil)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if summary.Status != StatusPartial || summary.EventsCompared != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.StoppedAt == nil || summary.StoppedAt.FixtureLine != 1 || summary.StoppedAt.Reason != EventStatusMalformedInput {
		t.Fatalf("stopped_at = %+v", summary.StoppedAt)
	}
	if summary.GateOutcome != GateOutcomeUnchecked {
		t.Fatalf("gate_outcome = %q", summary.GateOutcome)
	}
}

type repeatReader struct {
	remaining int64
	b         byte
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = r.b
	}
	r.remaining -= int64(n)
	return n, nil
}

type canceledAfterLineReader struct {
	line []byte
	err  error
}

func (r *canceledAfterLineReader) Read(p []byte) (int, error) {
	if len(r.line) > 0 {
		n := copy(p, r.line)
		r.line = r.line[n:]
		return n, nil
	}
	return 0, r.err
}

func TestCompareCanceledStreamIsIndeterminate(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	first := eventLine(t, cmdEvent("e1", "echo extra")) + "\n"
	reader := &canceledAfterLineReader{line: []byte(first), err: context.Canceled}
	summary, err := Compare(reader, base, cand, Options{Gates: []Gate{GateNewFinding}}, nil)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if summary.Status != StatusPartial || summary.GateOutcome != GateOutcomeUnchecked {
		t.Fatalf("canceled summary = %+v", summary)
	}
	if summary.EventsCompared != 1 || summary.FindingsAdded != 1 {
		t.Fatalf("completed lines should still be summarized: %+v", summary)
	}
	if summary.StoppedAt == nil || summary.StoppedAt.FixtureLine != 2 || summary.StoppedAt.Reason != EventStatusMalformedInput {
		t.Fatalf("stopped_at = %+v", summary.StoppedAt)
	}
	if len(summary.Gates) != 1 || summary.Gates[0].Outcome != GateOutcomeUnchecked {
		t.Fatalf("gates = %+v", summary.Gates)
	}
}

func TestCompareEngineEvaluationFailureIsIndeterminate(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	boom := ruleExpr("test.boom", "x")
	boom.Expr = `event.event_type == "command.exec" && event.command[10] == "x"`
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), boom)
	fixture := fixtureOf(t, cmdEvent("e1", "hi"), cmdEvent("e2", "echo base"))
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.Status != StatusPartial || summary.EventsCompared != 1 || summary.GateOutcome != GateOutcomeUnchecked {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.StoppedAt == nil || summary.StoppedAt.FixtureLine != 1 || summary.StoppedAt.Reason != EventStatusEvaluationFailure {
		t.Fatalf("stopped_at = %+v", summary.StoppedAt)
	}
	if len(sink.events) != 1 || sink.events[0].Status != EventStatusEvaluationFailure || sink.events[0].Error == nil || sink.events[0].Error.Kind != ErrorKindEvaluation {
		t.Fatalf("events = %+v", sink.events)
	}
	if len(sink.events[0].CandidateEvaluatorErrors) != 1 || sink.events[0].CandidateEvaluatorErrors[0].RuleID != "test.boom" {
		t.Fatalf("candidate errors = %+v", sink.events[0].CandidateEvaluatorErrors)
	}
}

func TestCompareCoverageRegressionDegradedAndGate(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "command.exec"`})
	shell := rule.Rule{ID: "shell.never", Expr: `shell_commands.exists(command, command.name == "never")`}
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "command.exec"`}, shell)
	parts := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		parts = append(parts, "true")
	}
	ev := cmdEvent("e1", strings.Join(parts, "; "))
	fixture := fixtureOf(t, ev)
	summary, sink := runCompare(t, fixture, base, cand, GateCoverageDegraded, GateNewFinding)
	if summary.Status != StatusCompleted {
		t.Fatalf("status = %q", summary.Status)
	}
	if summary.Coverage.BaselineShellParse.OK != 1 || summary.Coverage.CandidateShellParse.Degraded != 1 || summary.Coverage.Regressions != 1 {
		t.Fatalf("coverage = %+v", summary.Coverage)
	}
	gateBy := map[Gate]GateOutcome{}
	for _, gate := range summary.Gates {
		gateBy[gate.Gate] = gate
	}
	if gateBy[GateCoverageDegraded].Outcome != GateOutcomeFailed || gateBy[GateCoverageDegraded].Violations != 1 {
		t.Fatalf("gates = %+v", summary.Gates)
	}
	// No finding changed: base.rule matches both sides and shell.never matches
	// neither; the event_result exists solely to surface coverage loss.
	if summary.MatchesAdded != 0 || summary.MatchesRemoved != 0 || summary.UnchangedMatches != 1 || summary.EventsWithChanges != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 1 {
		t.Fatalf("events = %+v", sink.events)
	}
	evResult := sink.events[0]
	if len(evResult.Changes) != 0 || evResult.Coverage == nil || evResult.Coverage.Change != CoverageRegressed {
		t.Fatalf("event = %+v", evResult)
	}
	if evResult.Coverage.Baseline.ShellParse != ShellParseOK || evResult.Coverage.Candidate.ShellParse != ShellParseDegraded {
		t.Fatalf("coverage = %+v", evResult.Coverage)
	}
	if gateBy[GateNewFinding].Outcome != GateOutcomePassed {
		t.Fatalf("new-finding gate should pass: %+v", summary.Gates)
	}
}

func TestCompareCoverageUnusableFromSequenceRule(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`})
	seq := rule.Rule{
		ID: "chain.unusable",
		Sequence: &rule.SequenceSpec{
			WithinEvents: 4,
			Steps: []rule.SequenceStep{
				{Expr: `shell_commands.exists(command, command.name == "echo")`},
				{Expr: `event.event_type == "session.end"`},
			},
		},
	}
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`}, seq)
	fixture := fixtureOf(t, cmdEvent("u1", `echo "unterminated`))
	summary, sink := runCompare(t, fixture, base, cand, GateCoverageDegraded)
	if summary.Status != StatusCompleted {
		t.Fatalf("status = %q", summary.Status)
	}
	if summary.Coverage.CandidateShellParse.Unusable != 1 || summary.Coverage.Regressions != 1 {
		t.Fatalf("coverage = %+v", summary.Coverage)
	}
	if summary.GateOutcome != GateOutcomeFailed {
		t.Fatalf("gate_outcome = %q", summary.GateOutcome)
	}
	if len(sink.events) != 1 || sink.events[0].Coverage == nil || sink.events[0].Coverage.Candidate.ShellParse != ShellParseUnusable {
		t.Fatalf("events = %+v", sink.events)
	}
}

func TestCompareCoverageImprovementPassesGate(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "command.exec"`},
		rule.Rule{ID: "shell.never", Expr: `shell_commands.exists(command, command.name == "never")`})
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "command.exec"`})
	parts := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		parts = append(parts, "true")
	}
	fixture := fixtureOf(t, cmdEvent("e1", strings.Join(parts, "; ")))
	summary, sink := runCompare(t, fixture, base, cand, GateCoverageDegraded)
	if summary.Status != StatusCompleted || summary.GateOutcome != GateOutcomePassed || summary.Evaluation != EvaluationDegraded {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.Coverage.BaselineShellParse.Degraded != 1 || summary.Coverage.CandidateShellParse.OK != 1 || summary.Coverage.Improvements != 1 || summary.Coverage.Regressions != 0 {
		t.Fatalf("coverage = %+v", summary.Coverage)
	}
	if len(sink.events) != 1 || sink.events[0].Coverage == nil || sink.events[0].Coverage.Change != CoverageImproved {
		t.Fatalf("events = %+v", sink.events)
	}
}

func TestCompareEqualDegradedCoverageReportsEvaluationWithoutRelativeFailure(t *testing.T) {
	eng := mustEngine(t,
		rule.Rule{ID: "base.rule", Expr: `event.event_type == "command.exec"`},
		rule.Rule{ID: "shell.never", Expr: `shell_commands.exists(command, command.name == "never")`},
	)
	parts := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		parts = append(parts, "true")
	}
	fixture := fixtureOf(t, cmdEvent("e1", strings.Join(parts, "; ")))
	summary, sink := runCompare(t, fixture, eng, eng, GateCoverageDegraded, GateNewFinding)
	if summary.Status != StatusCompleted || summary.Evaluation != EvaluationDegraded {
		t.Fatalf("summary status=%q evaluation=%q", summary.Status, summary.Evaluation)
	}
	if summary.Coverage.BaselineShellParse.Degraded != 1 || summary.Coverage.CandidateShellParse.Degraded != 1 ||
		summary.Coverage.Regressions != 0 || summary.Coverage.Improvements != 0 {
		t.Fatalf("coverage = %+v", summary.Coverage)
	}
	// Coverage is equally degraded on both sides: the relative coverage gate
	// passes, but the summary records degraded evaluation for consumers that
	// require reliable shell analysis.
	if summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("gate_outcome = %q, gates = %+v", summary.GateOutcome, summary.Gates)
	}
	if len(sink.events) != 0 {
		t.Fatalf("equal coverage and unchanged matches should emit no event_result: %+v", sink.events)
	}
}

func TestCompareEqualUnusableCoverageReportsIncompleteEvaluation(t *testing.T) {
	eng := mustEngine(t,
		rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`},
		rule.Rule{ID: "shell.never", Expr: `shell_commands.exists(command, command.name == "never")`},
	)
	fixture := fixtureOf(t, cmdEvent("u1", `echo "unterminated`))
	summary, sink := runCompare(t, fixture, eng, eng, GateCoverageDegraded)
	if summary.Status != StatusCompleted || summary.Evaluation != EvaluationIncomplete {
		t.Fatalf("summary status=%q evaluation=%q", summary.Status, summary.Evaluation)
	}
	if summary.Coverage.BaselineShellParse.Unusable != 1 || summary.Coverage.CandidateShellParse.Unusable != 1 || summary.Coverage.Regressions != 0 {
		t.Fatalf("coverage = %+v", summary.Coverage)
	}
	if summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("relative gate should pass on equal unusable coverage: %+v", summary.Gates)
	}
	if len(sink.events) != 0 {
		t.Fatalf("equal unusable coverage should emit no event_result: %+v", sink.events)
	}
}

func TestCompareEvaluationClassificationOnPartialRun(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"))
	fixture := eventLine(t, cmdEvent("e1", "echo base")) + "\n{not json\n"
	summary, _ := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.Status != StatusPartial || summary.Evaluation != EvaluationIndeterminate {
		t.Fatalf("summary status=%q evaluation=%q", summary.Status, summary.Evaluation)
	}
}
