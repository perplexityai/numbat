package policyimpact

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/perplexityai/numbat/internal/model"
	"github.com/perplexityai/numbat/internal/rule"
	"github.com/perplexityai/numbat/internal/sequence"
)

// Options configures one comparison run.
type Options struct {
	// Gates are the opt-in regression gates to evaluate. Duplicates are
	// ignored and output order is canonical.
	Gates []Gate
	// NumbatVersion is copied into the summary; callers pass version.String().
	NumbatVersion string
	// RecordSchema is copied into the summary; empty defaults to
	// model.SchemaVersion.
	RecordSchema string
}

// sideEvaluator owns one policy's immutable engine and isolated sequence
// tracker. Baseline and candidate never share tracker state.
type sideEvaluator struct {
	engine  *rule.Engine
	tracker *sequence.Tracker
}

func newSide(eng *rule.Engine) *sideEvaluator {
	var tracker *sequence.Tracker
	if seqs := eng.SequenceRules(); len(seqs) > 0 {
		tracker = sequence.NewTracker(seqs, sequence.DefaultConfig())
	}
	return &sideEvaluator{engine: eng, tracker: tracker}
}

type matchKey struct {
	ruleID string
	via    string
}

type matchState struct {
	version     string
	severity    string
	finding     bool
	enforcement bool
}

func (m *matchState) exported() *MatchState {
	if m == nil {
		return nil
	}
	return &MatchState{
		RuleVersion:         m.version,
		Severity:            m.severity,
		Finding:             m.finding,
		EnforcementEligible: m.enforcement,
	}
}

type sideResult struct {
	matches       map[matchKey]*matchState
	coverage      SideCoverage
	evalErrors    []EvaluatorError
	sequenceError bool
}

// Compare streams the comparison of baseline and candidate over fixture events
// read from r. It emits catalog_change and changed event_result records through
// sink, and returns the terminal Summary for the caller to deliver. Input
// failures and evaluator failures are represented in the records and summary
// (StatusPartial), not returned as errors. A returned error is either a
// *SinkError (output delivery failed; reading stopped immediately) or a caller
// programming error (nil engine).
func Compare(r io.Reader, baseline, candidate *rule.Engine, opts Options, sink Sink) (Summary, error) {
	if baseline == nil || candidate == nil {
		return Summary{}, fmt.Errorf("policyimpact: baseline and candidate engines are required")
	}
	recordSchema := opts.RecordSchema
	if recordSchema == "" {
		recordSchema = model.SchemaVersion
	}
	gates := CanonicalGates(opts.Gates)
	baseSide := newSide(baseline)
	candSide := newSide(candidate)

	summary := Summary{
		Type:                          RecordSummary,
		SchemaVersion:                 ResultSchemaVersion,
		Status:                        StatusCompleted,
		BaselineRules:                 baseline.Len(),
		CandidateRules:                candidate.Len(),
		BaselineEnforceEligibleRules:  baseline.CountEnforceEligibleRules(),
		CandidateEnforceEligibleRules: candidate.CountEnforceEligibleRules(),
		NumbatVersion:                 opts.NumbatVersion,
		RecordSchema:                  recordSchema,
		Coverage: CoverageSummary{
			BaselineSequenceTrackerActive:  baseSide.tracker != nil,
			CandidateSequenceTrackerActive: candSide.tracker != nil,
		},
	}

	sendCatalog := func(change CatalogChange) error {
		if sink == nil {
			return nil
		}
		if err := sink.CatalogChange(change); err != nil {
			return &SinkError{Err: err}
		}
		return nil
	}
	sendEvent := func(result EventResult) error {
		if sink == nil {
			return nil
		}
		if err := sink.Event(result); err != nil {
			return &SinkError{Err: err}
		}
		return nil
	}

	// The effective catalog is immutable after compile, so catalog changes are
	// known before the fixture is read and are emitted first, sorted by rule id.
	catalogChanges, catalogSummary := diffCatalogs(baseline, candidate)
	summary.Catalog = catalogSummary
	for _, change := range catalogChanges {
		if err := sendCatalog(change); err != nil {
			return summary, err
		}
	}

	gateViolations := make(map[Gate]int, len(gatesInOrder))
	stopped := false

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), MaxFixtureLine)
	line := 0

	stopWith := func(result EventResult, reason string) error {
		if err := sendEvent(result); err != nil {
			return err
		}
		summary.StoppedAt = &Stopping{FixtureLine: result.FixtureLine, Reason: reason}
		summary.Status = StatusPartial
		stopped = true
		return nil
	}

loop:
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(raw) == 0 {
			continue
		}

		// Guard the record envelope before decoding event fields: an exported
		// finding, enforcement, indicator, or scan_summary record is not an
		// event and must never be compared as one.
		var envelope struct {
			RecordType *string `json:"record_type"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			err = stopWith(EventResult{
				Type:          RecordEventResult,
				SchemaVersion: ResultSchemaVersion,
				FixtureLine:   line,
				Status:        EventStatusMalformedInput,
				Error: &ErrorDetail{
					Kind:    ErrorKindDecode,
					Message: fmt.Sprintf("fixture line %d: %s", line, err.Error()),
				},
			}, EventStatusMalformedInput)
			if err != nil {
				return summary, err
			}
			break loop
		}
		if envelope.RecordType != nil && *envelope.RecordType != "" && *envelope.RecordType != "event" {
			err := stopWith(EventResult{
				Type:          RecordEventResult,
				SchemaVersion: ResultSchemaVersion,
				FixtureLine:   line,
				Status:        EventStatusMalformedInput,
				Error: &ErrorDetail{
					Kind:    ErrorKindNonEvent,
					Message: fmt.Sprintf("fixture line %d: record_type is not \"event\"; only event records can be compared", line),
				},
			}, EventStatusMalformedInput)
			if err != nil {
				return summary, err
			}
			break loop
		}

		var ev model.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			if err := stopWith(EventResult{
				Type:          RecordEventResult,
				SchemaVersion: ResultSchemaVersion,
				FixtureLine:   line,
				Status:        EventStatusMalformedInput,
				Error: &ErrorDetail{
					Kind:    ErrorKindDecode,
					Message: fmt.Sprintf("fixture line %d: %s", line, err.Error()),
				},
			}, EventStatusMalformedInput); err != nil {
				return summary, err
			}
			break loop
		}
		ev = ev.NormalizePaths()
		if err := ev.Validate(); err != nil {
			if err := stopWith(EventResult{
				Type:          RecordEventResult,
				SchemaVersion: ResultSchemaVersion,
				FixtureLine:   line,
				EventID:       ev.EventID,
				Status:        EventStatusMalformedInput,
				Error: &ErrorDetail{
					Kind:    ErrorKindValidate,
					Message: fmt.Sprintf("fixture line %d: %s", line, err.Error()),
				},
			}, EventStatusMalformedInput); err != nil {
				return summary, err
			}
			break loop
		}

		base := evalSide(baseSide, ev)
		cand := evalSide(candSide, ev)
		summary.EventsCompared++
		summary.BaselineMatches += len(base.matches)
		summary.CandidateMatches += len(cand.matches)
		summary.BaselineFindings += countFindings(base.matches)
		summary.CandidateFindings += countFindings(cand.matches)

		summary.Coverage.BaselineShellParse.add(base.coverage.ShellParse)
		summary.Coverage.CandidateShellParse.add(cand.coverage.ShellParse)
		cov := &CoverageComparison{Baseline: base.coverage, Candidate: cand.coverage}
		switch {
		case shellParseRank(cand.coverage.ShellParse) > shellParseRank(base.coverage.ShellParse):
			cov.Change = CoverageRegressed
			summary.Coverage.Regressions++
			gateViolations[GateCoverageDegraded]++
		case shellParseRank(cand.coverage.ShellParse) < shellParseRank(base.coverage.ShellParse):
			cov.Change = CoverageImproved
			summary.Coverage.Improvements++
		}

		changes := diffMatches(base.matches, cand.matches, &summary, gateViolations)
		if len(changes) > 0 {
			summary.EventsWithChanges++
		}

		status := EventStatusCompleted
		var errorDetail *ErrorDetail
		if len(base.evalErrors) > 0 || len(cand.evalErrors) > 0 || base.sequenceError || cand.sequenceError {
			status = EventStatusEvaluationFailure
			kind := ErrorKindEvaluation
			if base.sequenceError || cand.sequenceError {
				kind = ErrorKindSequence
			}
			errorDetail = &ErrorDetail{
				Kind: kind,
				Message: fmt.Sprintf("fixture line %d: evaluation failed (baseline: %d error(s), candidate: %d error(s))",
					line, len(base.evalErrors), len(cand.evalErrors)),
			}
		}

		if status != EventStatusCompleted || len(changes) > 0 || cov.Change != "" {
			result := EventResult{
				Type:                     RecordEventResult,
				SchemaVersion:            ResultSchemaVersion,
				FixtureLine:              line,
				EventID:                  ev.EventID,
				Status:                   status,
				Changes:                  changes,
				Coverage:                 cov,
				BaselineEvaluatorErrors:  base.evalErrors,
				CandidateEvaluatorErrors: cand.evalErrors,
				Error:                    errorDetail,
			}
			if status == EventStatusEvaluationFailure {
				if err := stopWith(result, EventStatusEvaluationFailure); err != nil {
					return summary, err
				}
				break loop
			}
			if err := sendEvent(result); err != nil {
				return summary, err
			}
		}
	}

	if !stopped {
		if err := sc.Err(); err != nil {
			if err := stopWith(EventResult{
				Type:          RecordEventResult,
				SchemaVersion: ResultSchemaVersion,
				FixtureLine:   line + 1,
				Status:        EventStatusMalformedInput,
				Error: &ErrorDetail{
					Kind:    ErrorKindScan,
					Message: fmt.Sprintf("scan fixture: %s", err.Error()),
				},
			}, EventStatusMalformedInput); err != nil {
				return summary, err
			}
		}
	}

	summary.Gates = make([]GateOutcome, 0, len(gates))
	summary.Evaluation = classifyEvaluation(summary.Status, summary.Coverage)
	switch {
	case summary.Status == StatusPartial:
		summary.GateOutcome = GateOutcomeUnchecked
		for _, gate := range gates {
			summary.Gates = append(summary.Gates, GateOutcome{
				Gate:       gate,
				Outcome:    GateOutcomeUnchecked,
				Violations: gateViolations[gate],
			})
		}
	case len(gates) == 0:
		summary.GateOutcome = GateOutcomeNotRequested
	default:
		summary.GateOutcome = GateOutcomePassed
		for _, gate := range gates {
			outcome := GateOutcomePassed
			if gateViolations[gate] > 0 {
				outcome = GateOutcomeFailed
				summary.GateOutcome = GateOutcomeFailed
			}
			summary.Gates = append(summary.Gates, GateOutcome{
				Gate:       gate,
				Outcome:    outcome,
				Violations: gateViolations[gate],
			})
		}
	}
	return summary, nil
}

func (c *ShellParseCounts) add(value string) {
	switch value {
	case ShellParseOK:
		c.OK++
	case ShellParseDegraded:
		c.Degraded++
	case ShellParseUnusable:
		c.Unusable++
	}
}

func countFindings(matches map[matchKey]*matchState) int {
	n := 0
	for _, state := range matches {
		if state.finding {
			n++
		}
	}
	return n
}

// evalSide mirrors the direct-evaluator semantics of rules test --json for one
// side: EvalDetailed for single-event rules plus one Observe on that side's
// tracker for sequence rules. Per-rule CEL errors and non-shell tracker errors
// are reported without suppressing matches from other rules for this event.
func evalSide(side *sideEvaluator, ev model.Event) sideResult {
	single, evalErrs, diag := side.engine.EvalDetailed(ev)
	result := sideResult{
		matches: make(map[matchKey]*matchState, len(single)),
		coverage: SideCoverage{
			ShellParse:            classifyShellParse(diag),
			SequenceTrackerActive: side.tracker != nil,
		},
		evalErrors: make([]EvaluatorError, 0, len(evalErrs)),
	}
	ensure := func(key matchKey) *matchState {
		state := result.matches[key]
		if state == nil {
			state = &matchState{}
			result.matches[key] = state
		}
		return state
	}
	for _, m := range single {
		state := ensure(matchKey{ruleID: m.Rule.ID, via: ViaEngine})
		state.version = m.Rule.Version
		state.severity = m.Rule.Severity
		state.finding = true
		if m.EnforcementMatch {
			state.enforcement = true
		}
	}
	for _, e := range evalErrs {
		result.evalErrors = append(result.evalErrors, EvaluatorError{RuleID: e.RuleID, Message: e.Message})
	}

	if side.tracker != nil {
		observation, err := side.tracker.Observe(ev)
		switch {
		case rule.IsShellAnalysisUnusable(err):
			result.coverage.ShellParse = ShellParseUnusable
		case rule.IsShellAnalysisError(err):
			result.coverage.ShellParse = ShellParseDegraded
		case err != nil:
			result.sequenceError = true
			result.evalErrors = append(result.evalErrors, EvaluatorError{Message: err.Error()})
		}
		enforceIndex := make(map[string]bool, len(observation.EnforcementRules))
		for _, r := range observation.EnforcementRules {
			enforceIndex[r.ID] = true
			state := ensure(matchKey{ruleID: r.ID, via: ViaSequence})
			state.version = r.Version
			state.severity = r.Severity
			state.enforcement = true
		}
		for _, c := range observation.Findings {
			state := ensure(matchKey{ruleID: c.Rule.ID, via: ViaSequence})
			state.version = c.Rule.Version
			state.severity = c.Rule.Severity
			state.finding = true
			if enforceIndex[c.Rule.ID] {
				state.enforcement = true
			}
		}
	}
	return result
}

func classifyShellParse(diag rule.EvalDiagnostics) string {
	if diag.ShellParseError == nil {
		return ShellParseOK
	}
	if diag.ShellUsable {
		return ShellParseDegraded
	}
	return ShellParseUnusable
}

// classifyEvaluation separates shell-analysis coverage quality from stream
// completion and gate outcome. A partial run is indeterminate; a completed run
// with unusable coverage is incomplete, with degraded-only coverage is
// degraded, and with ok coverage on both sides is complete relative to the
// supplied fixture.
func classifyEvaluation(status string, coverage CoverageSummary) string {
	if status != StatusCompleted {
		return EvaluationIndeterminate
	}
	base, cand := coverage.BaselineShellParse, coverage.CandidateShellParse
	if base.Unusable > 0 || cand.Unusable > 0 {
		return EvaluationIncomplete
	}
	if base.Degraded > 0 || cand.Degraded > 0 {
		return EvaluationDegraded
	}
	return EvaluationComplete
}

// diffCatalogs compares compiled rule snapshots by stable rule id. Definition
// edits are represented by the structural definition fingerprint; their effect
// on a fixture is additionally represented as event-level match differences.
func diffCatalogs(baseline, candidate *rule.Engine) ([]CatalogChange, CatalogSummary) {
	base := make(map[string]CatalogEntry, baseline.Len())
	for _, r := range baseline.Catalog() {
		base[r.ID] = CatalogEntry{
			RuleVersion:           r.Version,
			Severity:              r.Severity,
			EnforceEligible:       r.EnforceEligible,
			Mode:                  r.Mode,
			DefinitionFingerprint: r.DefinitionFingerprint,
		}
	}
	cand := make(map[string]CatalogEntry, candidate.Len())
	for _, r := range candidate.Catalog() {
		cand[r.ID] = CatalogEntry{
			RuleVersion:           r.Version,
			Severity:              r.Severity,
			EnforceEligible:       r.EnforceEligible,
			Mode:                  r.Mode,
			DefinitionFingerprint: r.DefinitionFingerprint,
		}
	}
	ids := make([]string, 0, len(base)+len(cand))
	seen := make(map[string]bool, len(base)+len(cand))
	for id := range base {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for id := range cand {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	var (
		changes []CatalogChange
		summary CatalogSummary
	)
	for _, id := range ids {
		b, hasBase := base[id]
		c, hasCand := cand[id]
		var kinds []string
		switch {
		case !hasBase && hasCand:
			kinds = append(kinds, ChangeRuleAdded)
			summary.Added++
		case hasBase && !hasCand:
			kinds = append(kinds, ChangeRuleRemoved)
			summary.Removed++
		case hasBase && hasCand:
			if b.RuleVersion != c.RuleVersion {
				kinds = append(kinds, ChangeCatalogVersion)
			}
			if b.Severity != c.Severity {
				kinds = append(kinds, ChangeCatalogSeverity)
			}
			if b.EnforceEligible != c.EnforceEligible {
				kinds = append(kinds, ChangeCatalogEnforce)
			}
			if b.Mode != c.Mode {
				kinds = append(kinds, ChangeCatalogMode)
			}
			if b.DefinitionFingerprint != c.DefinitionFingerprint {
				kinds = append(kinds, ChangeCatalogDefinition)
			}
			if len(kinds) > 0 {
				summary.Changed++
			}
		}
		if len(kinds) == 0 {
			continue
		}
		change := CatalogChange{
			Type:          RecordCatalogChange,
			SchemaVersion: ResultSchemaVersion,
			RuleID:        id,
			Changes:       kinds,
		}
		if hasBase {
			entry := b
			change.Baseline = &entry
		}
		if hasCand {
			entry := c
			change.Candidate = &entry
		}
		changes = append(changes, change)
	}
	return changes, summary
}

// diffMatches compares per-line match states by (rule id, via). Rule version
// and severity are attributes, so a version bump is reported as
// rule_version_changed on the same identity rather than remove+add.
func diffMatches(baseline, candidate map[matchKey]*matchState, summary *Summary, violations map[Gate]int) []Change {
	keys := make([]matchKey, 0, len(baseline)+len(candidate))
	seen := make(map[matchKey]bool, len(baseline)+len(candidate))
	for key := range baseline {
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	for key := range candidate {
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ruleID != keys[j].ruleID {
			return keys[i].ruleID < keys[j].ruleID
		}
		return keys[i].via < keys[j].via
	})

	var changes []Change
	for _, key := range keys {
		b := baseline[key]
		c := candidate[key]
		var kinds []string
		switch {
		case b == nil && c != nil:
			kinds = append(kinds, ChangeMatchAdded)
			summary.MatchesAdded++
			if c.finding {
				kinds = append(kinds, ChangeFindingAdded)
				summary.FindingsAdded++
			}
			if c.enforcement {
				kinds = append(kinds, ChangeEnforcementAdded)
				summary.EnforcementAdded++
			}
		case b != nil && c == nil:
			kinds = append(kinds, ChangeMatchRemoved)
			summary.MatchesRemoved++
			if b.finding {
				kinds = append(kinds, ChangeFindingRemoved)
				summary.FindingsRemoved++
			}
			if b.enforcement {
				kinds = append(kinds, ChangeEnforcementRemoved)
				summary.EnforcementRemoved++
			}
		case b != nil && c != nil:
			if !b.finding && c.finding {
				kinds = append(kinds, ChangeFindingAdded)
				summary.FindingsAdded++
			}
			if b.finding && !c.finding {
				kinds = append(kinds, ChangeFindingRemoved)
				summary.FindingsRemoved++
			}
			if !b.enforcement && c.enforcement {
				kinds = append(kinds, ChangeEnforcementAdded)
				summary.EnforcementAdded++
			}
			if b.enforcement && !c.enforcement {
				kinds = append(kinds, ChangeEnforcementRemoved)
				summary.EnforcementRemoved++
			}
			if b.version != c.version {
				kinds = append(kinds, ChangeRuleVersion)
				summary.VersionChanges++
			}
			if b.severity != c.severity {
				kinds = append(kinds, ChangeSeverity)
				summary.SeverityChanges++
			}
			if len(kinds) == 0 {
				summary.UnchangedMatches++
				continue
			}
		}

		change := Change{
			RuleID:    key.ruleID,
			Via:       key.via,
			Changes:   kinds,
			Baseline:  b.exported(),
			Candidate: c.exported(),
		}
		changes = append(changes, change)

		if contains(kinds, ChangeMatchAdded) || contains(kinds, ChangeFindingAdded) {
			violations[GateNewFinding]++
		}
		if contains(kinds, ChangeMatchRemoved) || contains(kinds, ChangeFindingRemoved) {
			violations[GateRemovedFinding]++
		}
		if contains(kinds, ChangeEnforcementAdded) {
			violations[GateEnforcementExpansion]++
		}
		if contains(kinds, ChangeSeverity) && b != nil && c != nil && severityRank(c.severity) > severityRank(b.severity) {
			violations[GateSeverityIncrease]++
		}
	}
	return changes
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
