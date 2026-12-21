package policyimpact

import (
	"testing"

	"github.com/perplexityai/numbat/internal/rule"
)

func sequenceRule(id string, maxMatches int, enforce bool, step1, step2 string) rule.Rule {
	r := rule.Rule{
		ID: id,
		Sequence: &rule.SequenceSpec{
			WithinEvents: 8,
			MaxMatches:   maxMatches,
			Steps: []rule.SequenceStep{
				{Expr: step1},
				{Expr: step2},
			},
		},
	}
	if enforce {
		r.Enforce = boolPtr(true)
	}
	return r
}

func pathStep(path string) string {
	return `event.event_type == "file.read" && event.file_path == "` + path + `"`
}

func TestCompareSequenceUnchangedBothSides(t *testing.T) {
	seq := sequenceRule("chain.demo", 1, false, pathStep("/a"), pathStep("/b"))
	base := mustEngine(t, seq)
	cand := mustEngine(t, seq)
	fixture := fixtureOf(t,
		sessionFileEvent("e1", "s1", "/a"),
		sessionFileEvent("e2", "s2", "/b"),
		sessionFileEvent("e3", "s1", "/b"),
	)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.GateOutcome != GateOutcomePassed {
		t.Fatalf("gate_outcome = %q", summary.GateOutcome)
	}
	if summary.BaselineMatches != 1 || summary.CandidateMatches != 1 || summary.UnchangedMatches != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.BaselineFindings != 1 || summary.CandidateFindings != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 0 {
		t.Fatalf("unchanged sequence run emitted events: %+v", sink.events)
	}
	if !summary.Coverage.BaselineSequenceTrackerActive || !summary.Coverage.CandidateSequenceTrackerActive {
		t.Fatalf("coverage = %+v", summary.Coverage)
	}
}

func TestCompareSequenceAddedByCandidateAndIndependentTrackers(t *testing.T) {
	base := mustEngine(t, ruleExpr("engine.only", "echo engine"))
	seq := sequenceRule("chain.demo", 1, false, pathStep("/a"), pathStep("/b"))
	cand := mustEngine(t, ruleExpr("engine.only", "echo engine"), seq)
	fixture := fixtureOf(t,
		cmdEvent("e1", "echo engine"),
		sessionFileEvent("e2", "s1", "/a"),
		sessionFileEvent("e3", "s1", "/b"),
	)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.GateOutcome != GateOutcomeFailed || summary.FindingsAdded != 1 || summary.MatchesAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.UnchangedMatches != 1 {
		t.Fatalf("engine match should be unchanged: %+v", summary)
	}
	if len(sink.events) != 1 || sink.events[0].FixtureLine != 3 {
		t.Fatalf("events = %+v", sink.events)
	}
	change := sink.events[0].Changes[0]
	if change.RuleID != "chain.demo" || change.Via != ViaSequence || !hasChange(change.Changes, ChangeMatchAdded) || !hasChange(change.Changes, ChangeFindingAdded) {
		t.Fatalf("change = %+v", change)
	}
	if change.Baseline != nil || change.Candidate == nil || !change.Candidate.Finding {
		t.Fatalf("change states = %+v -> %+v", change.Baseline, change.Candidate)
	}
	cov := sink.events[0].Coverage
	if cov == nil || cov.Baseline.SequenceTrackerActive || !cov.Candidate.SequenceTrackerActive {
		t.Fatalf("coverage = %+v", *cov)
	}
	if !summary.Coverage.CandidateSequenceTrackerActive || summary.Coverage.BaselineSequenceTrackerActive {
		t.Fatalf("summary coverage = %+v", summary.Coverage)
	}
}

func TestCompareSequencePartitionIsolation(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`})
	seq := sequenceRule("chain.partition", 1, false, pathStep("/a"), pathStep("/b"))
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`}, seq)
	fixture := fixtureOf(t,
		sessionFileEvent("a1", "s1", "/a"),
		sessionFileEvent("b2", "s2", "/b"), // cross-session must not complete s1's chain
		sessionFileEvent("a3", "s2", "/a"), // s2's chain starts after its /b
		sessionFileEvent("b4", "s1", "/b"), // completes s1's a1 chain
	)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.FindingsAdded != 1 || summary.MatchesAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 1 || sink.events[0].FixtureLine != 4 || sink.events[0].EventID != "b4" {
		t.Fatalf("events = %+v", sink.events)
	}
	if sink.events[0].Changes[0].Via != ViaSequence {
		t.Fatalf("change = %+v", sink.events[0].Changes[0])
	}
}

func TestCompareSequenceQuotaAndEnforcementOnlyMatches(t *testing.T) {
	seq := sequenceRule("chain.enforced", 1, true, pathStep("/a"), pathStep("/b"))
	cand := mustEngine(t, seq)
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`})
	fixture := fixtureOf(t,
		sessionFileEvent("a1", "s1", "/a"),
		sessionFileEvent("b1", "s1", "/b"),
		sessionFileEvent("a2", "s1", "/a"),
		sessionFileEvent("b2", "s1", "/b"), // quota suppresses finding, enforcement remains
	)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding, GateEnforcementExpansion)
	if summary.Status != StatusCompleted || summary.GateOutcome != GateOutcomeFailed {
		t.Fatalf("summary = %+v", summary)
	}
	// Both completions are new matches, but only the first emits a detection
	// finding; the second is visible only through the uncapped enforcement channel.
	if summary.MatchesAdded != 2 || summary.FindingsAdded != 1 || summary.EnforcementAdded != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 2 {
		t.Fatalf("events = %+v", sink.events)
	}
	first := sink.events[0].Changes[0]
	if !hasChange(first.Changes, ChangeMatchAdded) || !hasChange(first.Changes, ChangeFindingAdded) || !hasChange(first.Changes, ChangeEnforcementAdded) {
		t.Fatalf("first changes = %+v", first.Changes)
	}
	second := sink.events[1].Changes[0]
	if !hasChange(second.Changes, ChangeMatchAdded) || hasChange(second.Changes, ChangeFindingAdded) || !hasChange(second.Changes, ChangeEnforcementAdded) {
		t.Fatalf("second changes = %+v", second.Changes)
	}
	if second.Candidate == nil || second.Candidate.Finding || !second.Candidate.EnforcementEligible {
		t.Fatalf("second candidate state = %+v", second.Candidate)
	}
	gateBy := map[Gate]GateOutcome{}
	for _, gate := range summary.Gates {
		gateBy[gate.Gate] = gate
	}
	if gateBy[GateEnforcementExpansion].Violations != 2 {
		t.Fatalf("enforcement gate = %+v", gateBy[GateEnforcementExpansion])
	}
	if gateBy[GateNewFinding].Violations != 2 {
		t.Fatalf("new-finding gate = %+v", gateBy[GateNewFinding])
	}

	// With identical quota-limited policies on both sides, both the finding
	// and the enforcement-only state are unchanged (reporting no changes).
	summary, sink = runCompare(t, fixture, cand, cand, GateNewFinding, GateEnforcementExpansion)
	if summary.UnchangedMatches != 2 || summary.BaselineMatches != 2 || summary.CandidateMatches != 2 {
		t.Fatalf("identical quota summary = %+v", summary)
	}
	if summary.BaselineFindings != 1 || summary.CandidateFindings != 1 {
		t.Fatalf("identical quota findings = %+v", summary)
	}
	if summary.GateOutcome != GateOutcomePassed || len(sink.events) != 0 {
		t.Fatalf("identical quota outcome=%q events=%+v", summary.GateOutcome, sink.events)
	}
}

func TestCompareSequenceWallClockWindowOutOfOrder(t *testing.T) {
	seq := rule.Rule{
		ID: "chain.window",
		Sequence: &rule.SequenceSpec{
			Within: "10m",
			Steps: []rule.SequenceStep{
				{Expr: pathStep("/a")},
				{Expr: pathStep("/b")},
			},
		},
	}
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`})
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`}, seq)
	first := sessionFileEvent("e1", "s1", "/a")
	first.Timestamp = "2026-06-02T10:00:00Z"
	earlier := sessionFileEvent("e2", "s1", "/b")
	earlier.Timestamp = "2026-06-02T09:50:00Z" // endpoint before start: never matches
	later := sessionFileEvent("e3", "s1", "/b")
	later.Timestamp = "2026-06-02T10:05:00Z" // within window of e1
	fixture := fixtureOf(t, first, earlier, later)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.FindingsAdded != 1 || summary.MatchesAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 1 || sink.events[0].FixtureLine != 3 {
		t.Fatalf("events = %+v", sink.events)
	}
}

func TestCompareSequenceIndependentBaselineAndCandidateState(t *testing.T) {
	// Same rule id and via, different chain definitions. Baseline state must
	// not make the candidate chain match or vice versa.
	base := mustEngine(t, sequenceRule("chain.swap", 1, false, pathStep("/a"), pathStep("/b")))
	cand := mustEngine(t, sequenceRule("chain.swap", 1, false, pathStep("/c"), pathStep("/d")))
	fixture := fixtureOf(t,
		sessionFileEvent("e1", "s1", "/a"),
		sessionFileEvent("e2", "s1", "/c"),
		sessionFileEvent("e3", "s1", "/b"),
		sessionFileEvent("e4", "s1", "/d"),
	)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding, GateRemovedFinding)
	if summary.MatchesRemoved != 1 || summary.MatchesAdded != 1 || summary.FindingsRemoved != 1 || summary.FindingsAdded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(sink.events) != 2 {
		t.Fatalf("events = %+v", sink.events)
	}
	if sink.events[0].FixtureLine != 3 || !hasChange(sink.events[0].Changes[0].Changes, ChangeMatchRemoved) || sink.events[0].Changes[0].Candidate != nil {
		t.Fatalf("line 3 change = %+v", sink.events[0])
	}
	if sink.events[1].FixtureLine != 4 || !hasChange(sink.events[1].Changes[0].Changes, ChangeMatchAdded) || sink.events[1].Changes[0].Baseline != nil {
		t.Fatalf("line 4 change = %+v", sink.events[1])
	}
}

func TestCompareSequenceDuplicateEventIDIgnoredByTracker(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`})
	seq := sequenceRule("chain.dup", 1, false, pathStep("/a"), pathStep("/b"))
	cand := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`}, seq)
	first := sessionFileEvent("d1", "s1", "/a")
	duplicate := sessionFileEvent("d1", "s1", "/a")
	completion := sessionFileEvent("d2", "s1", "/b")
	fixture := fixtureOf(t, first, duplicate, completion)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	// Comparison identity includes fixture_line, so both duplicated /a lines
	// are evaluated by single-event rules independently; the sequence tracker
	// ignores the repeated event id within the partition, and the chain still
	// completes on d2.
	if summary.EventsCompared != 3 {
		t.Fatalf("events_compared = %d", summary.EventsCompared)
	}
	if summary.FindingsAdded != 1 || len(sink.events) != 1 || sink.events[0].EventID != "d2" {
		t.Fatalf("summary = %+v events = %+v", summary, sink.events)
	}
}

func TestCompareSequenceEvaluatorFailureIsIndeterminate(t *testing.T) {
	base := mustEngine(t, rule.Rule{ID: "base.rule", Expr: `event.event_type == "session.end"`})
	cand := mustEngine(t, rule.Rule{
		ID: "chain.boom",
		Sequence: &rule.SequenceSpec{
			WithinEvents: 4,
			Steps: []rule.SequenceStep{
				{Expr: `event.command[20] == "x"`},
				{Expr: `event.event_type == "file.read"`},
			},
		},
	})
	ev := cmdEvent("e1", "hi")
	fixture := fixtureOf(t, ev)
	summary, sink := runCompare(t, fixture, base, cand, GateNewFinding)
	if summary.Status != StatusPartial || summary.GateOutcome != GateOutcomeUnchecked {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.StoppedAt == nil || summary.StoppedAt.Reason != EventStatusEvaluationFailure {
		t.Fatalf("stopped_at = %+v", summary.StoppedAt)
	}
	if len(sink.events) != 1 || sink.events[0].Status != EventStatusEvaluationFailure {
		t.Fatalf("events = %+v", sink.events)
	}
	if sink.events[0].Error == nil || sink.events[0].Error.Kind != ErrorKindSequence {
		t.Fatalf("error = %+v", sink.events[0].Error)
	}
	if len(sink.events[0].CandidateEvaluatorErrors) == 0 {
		t.Fatalf("expected candidate evaluator errors: %+v", sink.events[0])
	}
}
