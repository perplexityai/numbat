package policyimpact

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/perplexityai/numbat/internal/model"
	"github.com/perplexityai/numbat/internal/rule"
)

// --- helpers ---------------------------------------------------------------

func mustEngine(t testing.TB, rules ...rule.Rule) *rule.Engine {
	t.Helper()
	for i := range rules {
		if rules[i].Title == "" {
			rules[i].Title = rules[i].ID
		}
		if rules[i].Version == "" {
			rules[i].Version = "1.0"
		}
		if rules[i].Severity == "" {
			rules[i].Severity = model.SeverityHigh
		}
	}
	eng, err := rule.NewEngine([]rule.Source{{Name: "synthetic", Rules: rules}})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return eng
}

func boolPtr(v bool) *bool { return &v }

func eventLine(t testing.TB, ev model.Event) string {
	t.Helper()
	if ev.SchemaVersion == "" {
		ev.SchemaVersion = model.SchemaVersion
	}
	if ev.SourceAgent == "" {
		ev.SourceAgent = "claude-code"
	}
	if ev.SourceType == "" {
		ev.SourceType = "artifact"
	}
	if ev.Confidence == "" {
		ev.Confidence = "high"
	}
	if ev.Evidence.ArtifactType == "" {
		ev.Evidence = model.Evidence{ArtifactType: "claude_jsonl", LocalPath: "/synthetic/x.jsonl", Line: 1}
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	return string(b)
}

func fixtureOf(t testing.TB, evs ...model.Event) string {
	t.Helper()
	var b strings.Builder
	for _, ev := range evs {
		b.WriteString(eventLine(t, ev))
		b.WriteByte('\n')
	}
	return b.String()
}

func cmdEvent(id, command string) model.Event {
	return model.Event{EventID: id, EventType: model.EventCommandExec, Command: command, SessionID: "s1"}
}

func fileEvent(id, path string) model.Event {
	return model.Event{EventID: id, EventType: model.EventFileRead, FilePath: path, SessionID: "s1"}
}

func sessionFileEvent(id, session, path string) model.Event {
	return model.Event{EventID: id, EventType: model.EventFileRead, FilePath: path, SessionID: session}
}

type captureSink struct {
	catalogs     []CatalogChange
	events       []EventResult
	failCatalog  int // 1-based call number, 0 disables
	failEvent    int
	catalogCalls int
	eventCalls   int
}

var errSink = errors.New("synthetic sink failure")

func (s *captureSink) CatalogChange(change CatalogChange) error {
	s.catalogCalls++
	if s.failCatalog > 0 && s.catalogCalls == s.failCatalog {
		return errSink
	}
	s.catalogs = append(s.catalogs, change)
	return nil
}

func (s *captureSink) Event(result EventResult) error {
	s.eventCalls++
	if s.failEvent > 0 && s.eventCalls == s.failEvent {
		return errSink
	}
	s.events = append(s.events, result)
	return nil
}

func runCompare(t *testing.T, fixture string, baseline, candidate *rule.Engine, gates ...Gate) (Summary, *captureSink) {
	t.Helper()
	sink := &captureSink{}
	summary, err := Compare(strings.NewReader(fixture), baseline, candidate, Options{
		Gates:         gates,
		NumbatVersion: "test",
	}, sink)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	return summary, sink
}

func ruleExpr(id, command string) rule.Rule {
	return rule.Rule{ID: id, Expr: fmt.Sprintf("event.event_type == \"command.exec\" && event.command == %q", command)}
}

func hasChange(changes []string, want string) bool {
	for _, c := range changes {
		if c == want {
			return true
		}
	}
	return false
}

// --- core comparison tests -------------------------------------------------

func TestCompareIdenticalPolicies(t *testing.T) {
	eng := mustEngine(t, ruleExpr("test.rule", "cat .env"))
	fixture := fixtureOf(t,
		cmdEvent("e1", "cat .env"),
		cmdEvent("e2", "echo hi"),
	)
	summary, sink := runCompare(t, fixture, eng, eng, GateNewFinding, GateRemovedFinding)
	if summary.Status != StatusCompleted {
		t.Fatalf("status = %q", summary.Status)
	}
	if summary.GateOutcome != GateOutcomePassed || summary.Evaluation != EvaluationComplete {
		t.Fatalf("gate_outcome = %q evaluation = %q", summary.GateOutcome, summary.Evaluation)
	}
	if summary.EventsCompared != 2 || summary.EventsWithChanges != 0 {
		t.Fatalf("events compared=%d changed=%d", summary.EventsCompared, summary.EventsWithChanges)
	}
	if summary.UnchangedMatches != 1 || summary.BaselineFindings != 1 || summary.CandidateFindings != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.catalogs) != 0 || len(sink.events) != 0 {
		t.Fatalf("identical policies must emit no changes: catalogs=%+v events=%+v", sink.catalogs, sink.events)
	}
	if len(summary.Gates) != 2 || summary.Gates[0].Gate != GateNewFinding || summary.Gates[1].Gate != GateRemovedFinding {
		t.Fatalf("gates = %+v", summary.Gates)
	}
}

func TestCompareEmptyInput(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.base", "echo base"))
	cand := mustEngine(t, ruleExpr("test.base", "echo base"), ruleExpr("test.added", "echo added"))
	summary, sink := runCompare(t, "", base, cand, GateNewFinding)
	if summary.Status != StatusCompleted || summary.EventsCompared != 0 || summary.Evaluation != EvaluationComplete {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("gate_outcome = %q", summary.GateOutcome)
	}
	// Catalog differences are reported even with an empty corpus.
	if len(sink.catalogs) != 1 || sink.catalogs[0].RuleID != "test.added" || !hasChange(sink.catalogs[0].Changes, ChangeRuleAdded) {
		t.Fatalf("catalogs = %+v", sink.catalogs)
	}
	if summary.Catalog.Added != 1 || summary.Catalog.Removed != 0 || summary.Catalog.Changed != 0 {
		t.Fatalf("catalog summary = %+v", summary.Catalog)
	}
}

func TestCompareAddedAndRemovedRules(t *testing.T) {
	base := mustEngine(t,
		ruleExpr("test.keep", "cat .env"),
		ruleExpr("test.removed", "echo removed"),
	)
	cand := mustEngine(t,
		ruleExpr("test.keep", "cat .env"),
		ruleExpr("test.added", "echo added"),
	)
	fixture := fixtureOf(t,
		cmdEvent("e1", "cat .env"),
		cmdEvent("e2", "echo removed"),
		cmdEvent("e3", "echo added"),
	)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding, GateRemovedFinding)
	if summary.Status != StatusCompleted || summary.GateOutcome != GateOutcomeFailed {
		t.Fatalf("summary status=%q outcome=%q", summary.Status, summary.GateOutcome)
	}
	if summary.MatchesAdded != 1 || summary.FindingsAdded != 1 || summary.MatchesRemoved != 1 || summary.FindingsRemoved != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.Catalog.Added != 1 || summary.Catalog.Removed != 1 {
		t.Fatalf("catalog = %+v", summary.Catalog)
	}
	// Event results are emitted only for changed lines, in fixture order.
	if len(sink.events) != 2 {
		t.Fatalf("events = %+v", sink.events)
	}
	if sink.events[0].FixtureLine != 2 || sink.events[0].EventID != "e2" {
		t.Fatalf("first change = %+v", sink.events[0])
	}
	if !hasChange(sink.events[0].Changes[0].Changes, ChangeMatchRemoved) || !hasChange(sink.events[0].Changes[0].Changes, ChangeFindingRemoved) {
		t.Fatalf("removed changes = %+v", sink.events[0].Changes[0].Changes)
	}
	if sink.events[1].FixtureLine != 3 || !hasChange(sink.events[1].Changes[0].Changes, ChangeMatchAdded) {
		t.Fatalf("added change = %+v", sink.events[1])
	}
	for _, gate := range summary.Gates {
		if gate.Outcome != GateOutcomeFailed {
			t.Fatalf("expected gate failure: %+v", summary.Gates)
		}
	}
}

func TestCompareVersionBumpIsNotRemoveAdd(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh, Expr: `event.command == "cat .env"`})
	cand := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.1", Severity: model.SeverityHigh, Expr: `event.command == "cat .env"`})
	fixture := fixtureOf(t, cmdEvent("e1", "cat .env"))
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding, GateRemovedFinding)
	if summary.MatchesAdded != 0 || summary.MatchesRemoved != 0 || summary.FindingsAdded != 0 || summary.FindingsRemoved != 0 {
		t.Fatalf("version bump reported as add/remove: %+v", summary)
	}
	if summary.VersionChanges != 1 || summary.UnchangedMatches != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("gate_outcome = %q, want passed", summary.GateOutcome)
	}
	if len(sink.catalogs) != 1 || !hasChange(sink.catalogs[0].Changes, ChangeCatalogVersion) {
		t.Fatalf("catalogs = %+v", sink.catalogs)
	}
	if len(sink.events) != 1 || len(sink.events[0].Changes) != 1 {
		t.Fatalf("events = %+v", sink.events)
	}
	change := sink.events[0].Changes[0]
	if change.RuleID != "test.rule" || change.Via != ViaEngine {
		t.Fatalf("change = %+v", change)
	}
	if len(change.Changes) != 1 || change.Changes[0] != ChangeRuleVersion {
		t.Fatalf("changes = %+v, want only rule_version_changed", change.Changes)
	}
	if change.Baseline == nil || change.Candidate == nil || change.Baseline.RuleVersion != "1.0" || change.Candidate.RuleVersion != "1.1" {
		t.Fatalf("states = %+v / %+v", change.Baseline, change.Candidate)
	}
}

func TestCompareSeverityChangeAndGate(t *testing.T) {
	fixture := fixtureOf(t, cmdEvent("e1", "cat .env"))
	upBase := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityMedium, Expr: `event.command == "cat .env"`})
	upCand := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityCritical, Expr: `event.command == "cat .env"`})
	summary, sink := runCompare(t, fixture, upBase, upCand, GateSeverityIncrease)
	if summary.SeverityChanges != 1 || summary.VersionChanges != 0 || summary.GateOutcome != GateOutcomeFailed {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 1 || !hasChange(sink.events[0].Changes[0].Changes, ChangeSeverity) || hasChange(sink.events[0].Changes[0].Changes, ChangeRuleVersion) {
		t.Fatalf("events = %+v", sink.events)
	}
	if sink.events[0].Changes[0].Baseline.Severity != model.SeverityMedium || sink.events[0].Changes[0].Candidate.Severity != model.SeverityCritical {
		t.Fatalf("severity states = %+v", sink.events[0].Changes[0])
	}
	if len(summary.Gates) != 1 || summary.Gates[0].Violations != 1 {
		t.Fatalf("gates = %+v", summary.Gates)
	}
	// Lowering severity reports the change but does not fail the increase gate.
	summary, sink = runCompare(t, fixture, upCand, upBase, GateSeverityIncrease)
	if summary.SeverityChanges != 1 || summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("downgrade summary = %+v", summary)
	}
	if len(sink.events) != 1 || !hasChange(sink.events[0].Changes[0].Changes, ChangeSeverity) {
		t.Fatalf("downgrade events = %+v", sink.events)
	}
}

func TestCompareEnforcementEligibilityTransitions(t *testing.T) {
	fixture := fixtureOf(t, cmdEvent("e1", "cat .env"))
	off := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh, Expr: `event.command == "cat .env"`})
	on := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh, Enforce: boolPtr(true), Expr: `event.command == "cat .env"`})

	summary, sink := runCompare(t, fixture, off, on, GateEnforcementExpansion, GateNewFinding, GateRemovedFinding)
	if summary.EnforcementAdded != 1 || summary.GateOutcome != GateOutcomeFailed {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.FindingsAdded != 0 || summary.MatchesAdded != 0 || summary.UnchangedMatches != 0 {
		t.Fatalf("finding count changes should be zero: %+v", summary)
	}
	change := sink.events[0].Changes[0]
	if len(change.Changes) != 1 || change.Changes[0] != ChangeEnforcementAdded {
		t.Fatalf("changes = %+v", change.Changes)
	}
	if change.Baseline.Finding != true || change.Baseline.EnforcementEligible != false ||
		change.Candidate.Finding != true || change.Candidate.EnforcementEligible != true {
		t.Fatalf("states = %+v -> %+v", change.Baseline, change.Candidate)
	}
	gateBy := map[Gate]GateOutcome{}
	for _, gate := range summary.Gates {
		gateBy[gate.Gate] = gate
	}
	if gateBy[GateEnforcementExpansion].Outcome != GateOutcomeFailed || gateBy[GateEnforcementExpansion].Violations != 1 {
		t.Fatalf("gates = %+v", summary.Gates)
	}
	// new-finding and removed-finding still pass: the finding itself already existed.
	if gateBy[GateNewFinding].Outcome != GateOutcomePassed || gateBy[GateRemovedFinding].Outcome != GateOutcomePassed {
		t.Fatalf("gates = %+v", summary.Gates)
	}

	summary, sink = runCompare(t, fixture, on, off, GateEnforcementExpansion)
	if summary.EnforcementRemoved != 1 || summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("loss summary = %+v", summary)
	}
	if !hasChange(sink.events[0].Changes[0].Changes, ChangeEnforcementRemoved) || len(sink.events[0].Changes[0].Changes) != 1 {
		t.Fatalf("loss changes = %+v", sink.events[0].Changes[0].Changes)
	}
}

func TestCompareDisabledRuleAndBuiltinStyleReplacement(t *testing.T) {
	// A same-id candidate definition replaces every field of the baseline
	// definition. Disabling the candidate rule removes it from the compiled
	// catalog, which appears as rule_removed plus finding changes.
	base := mustEngine(t, rule.Rule{ID: "secrets.agent_read_env", Version: "1.0", Severity: model.SeverityHigh, Expr: `event.command == "cat .env"`})
	cand := mustEngine(t, rule.Rule{ID: "secrets.agent_read_env", Version: "2.0", Severity: model.SeverityLow, Enforce: boolPtr(true), Expr: `event.command == "cat .env"`})
	fixture := fixtureOf(t, cmdEvent("e1", "cat .env"))
	summary, sink := runCompare(t, fixture, base, cand, GateEnforcementExpansion, GateSeverityIncrease)
	if summary.MatchesAdded > 0 || summary.MatchesRemoved > 0 {
		t.Fatalf("replacement must keep identity: %+v", summary)
	}
	if summary.VersionChanges != 1 || summary.SeverityChanges != 1 || summary.EnforcementAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	change := sink.events[0].Changes[0]
	if change.RuleID != "secrets.agent_read_env" || len(change.Changes) != 3 {
		t.Fatalf("change = %+v", change)
	}
	catalog := sink.catalogs[0]
	if catalog.RuleID != "secrets.agent_read_env" {
		t.Fatalf("catalog = %+v", catalog)
	}
	if !hasChange(catalog.Changes, ChangeCatalogVersion) || !hasChange(catalog.Changes, ChangeCatalogSeverity) || !hasChange(catalog.Changes, ChangeCatalogEnforce) {
		t.Fatalf("catalog changes = %+v", catalog.Changes)
	}

	// Removing the rule (candidate catalog has a different rule id) reports
	// rule_removed and finding_removed.
	other := mustEngine(t, ruleExpr("other.rule", "echo other"))
	summary, sink = runCompare(t, fixture, base, other, GateRemovedFinding)
	if summary.Catalog.Removed != 1 || summary.MatchesRemoved != 1 || summary.FindingsRemoved != 1 {
		t.Fatalf("removed summary = %+v", summary)
	}
	var removedSeen bool
	for _, catalog := range sink.catalogs {
		if catalog.RuleID == "secrets.agent_read_env" && hasChange(catalog.Changes, ChangeRuleRemoved) {
			removedSeen = true
		}
	}
	if !removedSeen {
		t.Fatalf("catalogs = %+v, want rule_removed for secrets.agent_read_env", sink.catalogs)
	}
}

func TestCompareRuleModeChange(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh, Expr: `event.event_type == "file.read"`})
	cand := mustEngine(t, rule.Rule{
		ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh,
		Sequence: &rule.SequenceSpec{WithinEvents: 4, Steps: []rule.SequenceStep{
			{Expr: `event.event_type == "file.read"`},
			{Expr: `event.event_type == "file.read"`},
		}},
	})
	fixture := fixtureOf(t, fileEvent("e1", "/a"), fileEvent("e2", "/b"))
	summary, sink := runCompare(t, fixture, base, cand)
	if summary.Catalog.Changed != 1 {
		t.Fatalf("catalog = %+v", summary.Catalog)
	}
	if len(sink.catalogs) != 1 || !hasChange(sink.catalogs[0].Changes, ChangeCatalogMode) {
		t.Fatalf("catalogs = %+v", sink.catalogs)
	}
	// The mode change creates a new sequence match on line 2 while the engine
	// match disappears from both lines, all under the same rule id.
	if summary.MatchesRemoved != 2 || summary.MatchesAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.FindingsRemoved != 2 || summary.FindingsAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	var sawSequence bool
	for _, ev := range sink.events {
		for _, change := range ev.Changes {
			if change.Via == ViaSequence {
				sawSequence = true
			}
		}
	}
	if !sawSequence {
		t.Fatalf("expected sequence via in changes: %+v", sink.events)
	}
}

func TestCompareCatalogDefinitionChange(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh, Title: "Rule", Expr: `event.command == "echo a"`})
	cand := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh, Title: "Rule", Expr: `event.command == "echo b"`})
	summary, sink := runCompare(t, "", base, cand, GateNewFinding)
	if summary.Status != StatusCompleted || summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("catalog-only change must not fail event gates: %+v", summary)
	}
	if summary.Catalog.Changed != 1 || len(sink.catalogs) != 1 {
		t.Fatalf("catalog summary=%+v changes=%+v", summary.Catalog, sink.catalogs)
	}
	change := sink.catalogs[0]
	if !hasChange(change.Changes, ChangeCatalogDefinition) {
		t.Fatalf("catalog changes = %+v, want %s", change.Changes, ChangeCatalogDefinition)
	}
	if change.Baseline == nil || change.Candidate == nil {
		t.Fatalf("catalog entries = %+v", change)
	}
	if change.Baseline.DefinitionFingerprint == "" || change.Candidate.DefinitionFingerprint == "" ||
		change.Baseline.DefinitionFingerprint == change.Candidate.DefinitionFingerprint {
		t.Fatalf("definition fingerprints baseline=%q candidate=%q", change.Baseline.DefinitionFingerprint, change.Candidate.DefinitionFingerprint)
	}
	if hasChange(change.Changes, ChangeCatalogVersion) || hasChange(change.Changes, ChangeCatalogSeverity) ||
		hasChange(change.Changes, ChangeCatalogEnforce) || hasChange(change.Changes, ChangeCatalogMode) {
		t.Fatalf("unexpected unrelated catalog changes: %+v", change.Changes)
	}

	// Title/description-only edits are cosmetic and produce no catalog change.
	cosmetic := mustEngine(t, rule.Rule{ID: "test.rule", Version: "1.0", Severity: model.SeverityHigh, Title: "Renamed", Description: "Changed", Expr: `event.command == "echo a"`})
	summary, sink = runCompare(t, "", base, cosmetic)
	if summary.Catalog != (CatalogSummary{}) || len(sink.catalogs) != 0 {
		t.Fatalf("cosmetic edit produced catalog change: summary=%+v catalogs=%+v", summary.Catalog, sink.catalogs)
	}

	// Sequence definition edits are also visible under the same catalog id.
	seqBase := mustEngine(t, sequenceRule("chain.def", 1, false, pathStep("/a"), pathStep("/b")))
	seqCand := mustEngine(t, sequenceRule("chain.def", 1, false, pathStep("/a"), pathStep("/c")))
	summary, sink = runCompare(t, "", seqBase, seqCand)
	if summary.Catalog.Changed != 1 || len(sink.catalogs) != 1 || !hasChange(sink.catalogs[0].Changes, ChangeCatalogDefinition) {
		t.Fatalf("sequence definition change: summary=%+v catalogs=%+v", summary.Catalog, sink.catalogs)
	}
}

func TestCompareGatesNoneAndCanonicalOrder(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	fixture := fixtureOf(t, cmdEvent("e1", "echo extra"))

	summary, _ := runCompare(t, fixture, base, cand)
	if summary.GateOutcome != GateOutcomeNotRequested || len(summary.Gates) != 0 {
		t.Fatalf("no-gate summary = %+v", summary)
	}

	summary, _ = runCompare(t, fixture, base, cand, GateCoverageDegraded, GateNewFinding, GateNewFinding, GateEnforcementExpansion)
	if summary.GateOutcome != GateOutcomeFailed {
		t.Fatalf("gate_outcome = %q", summary.GateOutcome)
	}
	wantOrder := []Gate{GateNewFinding, GateEnforcementExpansion, GateCoverageDegraded}
	if len(summary.Gates) != len(wantOrder) {
		t.Fatalf("gates = %+v", summary.Gates)
	}
	for i, gate := range wantOrder {
		if summary.Gates[i].Gate != gate {
			t.Fatalf("gates[%d] = %q, want %q", i, summary.Gates[i].Gate, gate)
		}
	}
}

func TestCompareSinkDeliveryFailureStopsProcessing(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	fixture := fixtureOf(t,
		cmdEvent("e1", "echo extra"),
		cmdEvent("e2", "echo extra"),
	)
	sink := &captureSink{failEvent: 1}
	_, err := Compare(strings.NewReader(fixture), base, cand, Options{}, sink)
	var sinkErr *SinkError
	if !errors.As(err, &sinkErr) {
		t.Fatalf("err = %v, want *SinkError", err)
	}
	if !errors.Is(err, errSink) {
		t.Fatalf("err = %v, want wrapped sink failure", err)
	}
	if sink.eventCalls != 1 {
		t.Fatalf("event calls = %d, want stop after first failure", sink.eventCalls)
	}

	// Catalog delivery failure stops before reading any fixture line.
	sink = &captureSink{failCatalog: 1}
	_, err = Compare(strings.NewReader(fixture), base, cand, Options{}, sink)
	if !errors.As(err, &sinkErr) || sink.eventCalls != 0 {
		t.Fatalf("catalog sink failure: err=%v eventCalls=%d", err, sink.eventCalls)
	}

	// A nil engine is a caller error, not a result.
	if _, err := Compare(strings.NewReader(""), nil, cand, Options{}, nil); err == nil {
		t.Fatal("expected nil engine error")
	}
}

func TestComparePartialSummaryReportsGatesUnchecked(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	fixture := fixtureOf(t, cmdEvent("e1", "echo extra")) + "{not json\n" + eventLine(t, cmdEvent("e3", "echo extra")) + "\n"
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.Status != StatusPartial || summary.GateOutcome != GateOutcomeUnchecked {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.StoppedAt == nil || summary.StoppedAt.FixtureLine != 2 || summary.StoppedAt.Reason != EventStatusMalformedInput {
		t.Fatalf("stopped_at = %+v", summary.StoppedAt)
	}
	if len(summary.Gates) != 1 || summary.Gates[0].Outcome != GateOutcomeUnchecked {
		t.Fatalf("gates = %+v", summary.Gates)
	}
	// Line 3 was never evaluated.
	if summary.EventsCompared != 1 {
		t.Fatalf("events_compared = %d, want 1", summary.EventsCompared)
	}
	if len(sink.events) != 2 {
		t.Fatalf("events = %+v", sink.events)
	}
	if sink.events[1].Status != EventStatusMalformedInput || sink.events[1].Error == nil || sink.events[1].Error.Kind != ErrorKindDecode {
		t.Fatalf("malformed event = %+v", sink.events[1])
	}
}

func TestCompareNoEventLeakInOutput(t *testing.T) {
	secret := "sk-live-SYNTHETICSECRET123456"
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, rule.Rule{ID: "test.secret", Version: "1.0", Severity: model.SeverityHigh, Expr: `event.event_type == "command.exec" && event.command.contains("curl")`})
	ev := model.Event{
		EventID: "e1", EventType: model.EventCommandExec,
		Command:        "curl -H 'Authorization: Bearer " + secret + "' https://example.invalid/" + secret,
		ContentPreview: "api_key=" + secret,
		ToolInput:      `{"token":"` + secret + `"}`,
		SessionID:      "s1",
	}
	fixture := fixtureOf(t, ev)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.FindingsAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	blob, err := json.Marshal(struct {
		Summary Summary
		Catalog []CatalogChange
		Events  []EventResult
	}{summary, sink.catalogs, sink.events})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), secret) {
		t.Fatalf("comparison output leaked event content: %s", blob)
	}
	if strings.Contains(string(blob), "curl") || strings.Contains(string(blob), "api_key") {
		t.Fatalf("comparison output echoed event fields: %s", blob)
	}
}

func TestCompareReaderErrorBecomesPartialScanFailure(t *testing.T) {
	base := mustEngine(t, ruleExpr("test.rule", "echo base"))
	cand := mustEngine(t, ruleExpr("test.rule", "echo base"), ruleExpr("test.extra", "echo extra"))
	line := eventLine(t, cmdEvent("e1", "echo extra")) + "\n"
	reader := io.MultiReader(strings.NewReader(line), errorReader{})
	summary, err := Compare(reader, base, cand, Options{}, nil)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if summary.Status != StatusPartial || summary.StoppedAt == nil || summary.StoppedAt.Reason != EventStatusMalformedInput {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.EventsCompared != 1 {
		t.Fatalf("events_compared = %d", summary.EventsCompared)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("synthetic stream interruption") }
