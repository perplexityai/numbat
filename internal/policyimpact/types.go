// Package policyimpact compares two compiled Numbat rule catalogs over one
// explicit corpus of normalized events. It reuses the existing rule engine and
// sequence tracker (one isolated engine and tracker per policy) and reports
// catalog changes, per-finding changes with stable identity, coverage
// uncertainty, and opt-in gate outcomes.
//
// The package is deterministic and side-effect free: it performs no file,
// network, clock, or environment access. Callers own fixture opening, rule
// loading, and output delivery. Output records use the versioned
// rules-compare-result.v1 contract documented in
// docs/schema/rules-compare-result.v1.md. This surface is CLI-adjacent and is
// independent of the wire record schema (model.SchemaVersion).
package policyimpact

import "github.com/perplexityai/numbat/internal/model"

// ResultSchemaVersion identifies the machine-readable NDJSON comparison stream.
// Any breaking change to the envelope requires a new major version.
const ResultSchemaVersion = "rules-compare-result.v1"

// MaxFixtureLine bounds one fixture line, matching the rules test fixture cap.
const MaxFixtureLine = 64 * 1024 * 1024

// Record type discriminators in the comparison stream.
const (
	RecordCatalogChange = "catalog_change"
	RecordEventResult   = "event_result"
	RecordSummary       = "summary"
)

// Run statuses.
const (
	StatusCompleted = "completed"
	StatusPartial   = "partial"
)

// Event result statuses and stop reasons.
const (
	EventStatusCompleted         = "completed"
	EventStatusMalformedInput    = "malformed_input"
	EventStatusEvaluationFailure = "evaluation_failure"
)

// Error kinds for an event that stopped the comparison.
const (
	ErrorKindDecode     = "decode"
	ErrorKindValidate   = "validate"
	ErrorKindNonEvent   = "non_event_record"
	ErrorKindScan       = "scan"
	ErrorKindEvaluation = "evaluation"
	ErrorKindSequence   = "sequence"
)

// Rules evaluation mode labels (mirroring rule.CatalogRule.Mode).
const (
	ModeEngine   = "engine"
	ModeSequence = "sequence"
)

// Via labels for a matched rule.
const (
	ViaEngine   = "engine"
	ViaSequence = "sequence"
)

// Match/finding change kinds attached to a Change.
const (
	ChangeMatchAdded         = "match_added"
	ChangeMatchRemoved       = "match_removed"
	ChangeFindingAdded       = "finding_added"
	ChangeFindingRemoved     = "finding_removed"
	ChangeEnforcementAdded   = "enforcement_added"
	ChangeEnforcementRemoved = "enforcement_removed"
	ChangeRuleVersion        = "rule_version_changed"
	ChangeSeverity           = "severity_changed"
)

// Catalog change kinds attached to a CatalogChange.
const (
	ChangeRuleAdded         = "rule_added"
	ChangeRuleRemoved       = "rule_removed"
	ChangeCatalogVersion    = "rule_version_changed"
	ChangeCatalogSeverity   = "rule_severity_changed"
	ChangeCatalogEnforce    = "rule_enforcement_eligibility_changed"
	ChangeCatalogMode       = "rule_mode_changed"
	ChangeCatalogDefinition = "rule_definition_changed"
)

// Coverage change labels.
const (
	CoverageRegressed = "regressed"
	CoverageImproved  = "improved"
)

// Gate names accepted by --fail-on.
const (
	GateNewFinding           Gate = "new-finding"
	GateRemovedFinding       Gate = "removed-finding"
	GateEnforcementExpansion Gate = "enforcement-expansion"
	GateSeverityIncrease     Gate = "severity-increase"
	GateCoverageDegraded     Gate = "coverage-degraded"
)

// Gate is one opt-in regression gate.
type Gate string

// gatesInOrder is the canonical, deterministic gate order used in output.
var gatesInOrder = []Gate{
	GateNewFinding,
	GateRemovedFinding,
	GateEnforcementExpansion,
	GateSeverityIncrease,
	GateCoverageDegraded,
}

// AllGates returns every supported gate in canonical order.
func AllGates() []Gate { return append([]Gate(nil), gatesInOrder...) }

// ParseGate validates a gate name.
func ParseGate(name string) (Gate, bool) {
	for _, gate := range gatesInOrder {
		if string(gate) == name {
			return gate, true
		}
	}
	return "", false
}

// CanonicalGates returns the requested gates deduplicated in canonical order.
func CanonicalGates(requested []Gate) []Gate {
	want := make(map[Gate]bool, len(requested))
	for _, gate := range requested {
		want[gate] = true
	}
	var out []Gate
	for _, gate := range gatesInOrder {
		if want[gate] {
			out = append(out, gate)
		}
	}
	return out
}

// Gate outcome values.
const (
	GateOutcomeNotRequested = "not_requested"
	GateOutcomePassed       = "passed"
	GateOutcomeFailed       = "failed"
	GateOutcomeUnchecked    = "unchecked"
)

// Evaluation confidence classes for a completed or stopped run. They keep
// coverage uncertainty separate from gate outcomes and from stream status.
const (
	EvaluationComplete      = "complete"
	EvaluationDegraded      = "degraded"
	EvaluationIncomplete    = "incomplete"
	EvaluationIndeterminate = "indeterminate"
)

// MatchState is one side's observed state for a (fixture line, event id, rule
// id, via) identity. Finding and EnforcementEligible are independent:
// EnforcementEligible means the offline evaluator proved an enforce-eligible
// match (same gates as the live hook enforce path, including shell-safety). It
// never asserts that a host blocked anything.
type MatchState struct {
	RuleVersion         string `json:"rule_version"`
	Severity            string `json:"severity"`
	Finding             bool   `json:"finding"`
	EnforcementEligible bool   `json:"enforcement_eligible"`
}

// Change is one changed match identity for an event. RuleID and Via are stable
// across policy revisions; version, severity, finding, and enforcement state
// live in Baseline/Candidate so a version bump is one change, never a
// remove+add pair.
type Change struct {
	RuleID    string      `json:"rule_id"`
	Via       string      `json:"via"`
	Changes   []string    `json:"changes"`
	Baseline  *MatchState `json:"baseline,omitempty"`
	Candidate *MatchState `json:"candidate,omitempty"`
}

// SideCoverage is one side's evaluation coverage for one event.
type SideCoverage struct {
	ShellParse            string `json:"shell_parse"`
	SequenceTrackerActive bool   `json:"sequence_tracker_active"`
}

// CoverageComparison reports both sides' coverage for an event and whether
// shell-parse coverage regressed or improved.
type CoverageComparison struct {
	Baseline  SideCoverage `json:"baseline"`
	Candidate SideCoverage `json:"candidate"`
	Change    string       `json:"change,omitempty"`
}

// EvaluatorError names one rule or sequence step that failed at runtime.
type EvaluatorError struct {
	RuleID  string `json:"rule_id,omitempty"`
	Message string `json:"message"`
}

// ErrorDetail describes why a fixture line stopped the comparison.
type ErrorDetail struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// EventResult is emitted for each fixture line that has at least one finding
// change, differs in coverage, or stops the comparison. Unchanged clean lines
// produce no event_result; the summary counts them.
type EventResult struct {
	Type                     string              `json:"type"`
	SchemaVersion            string              `json:"schema_version"`
	FixtureLine              int                 `json:"fixture_line"`
	EventID                  string              `json:"event_id,omitempty"`
	Status                   string              `json:"status"`
	Changes                  []Change            `json:"changes,omitempty"`
	Coverage                 *CoverageComparison `json:"coverage,omitempty"`
	BaselineEvaluatorErrors  []EvaluatorError    `json:"baseline_evaluator_errors,omitempty"`
	CandidateEvaluatorErrors []EvaluatorError    `json:"candidate_evaluator_errors,omitempty"`
	Error                    *ErrorDetail        `json:"error,omitempty"`
}

// CatalogEntry is one side's policy attributes for a compiled rule.
// DefinitionFingerprint is the structural SHA-256 digest reported by
// rule.CatalogRule; it exposes definition changes without rule source and is
// not a semantic equivalence proof.
type CatalogEntry struct {
	RuleVersion           string `json:"rule_version"`
	Severity              string `json:"severity"`
	EnforceEligible       bool   `json:"enforcement_eligible"`
	Mode                  string `json:"mode"`
	DefinitionFingerprint string `json:"definition_fingerprint"`
}

// CatalogChange is one effective-catalog difference, emitted sorted by rule id.
type CatalogChange struct {
	Type          string        `json:"type"`
	SchemaVersion string        `json:"schema_version"`
	RuleID        string        `json:"rule_id"`
	Changes       []string      `json:"changes"`
	Baseline      *CatalogEntry `json:"baseline,omitempty"`
	Candidate     *CatalogEntry `json:"candidate,omitempty"`
}

// ShellParseCounts aggregates per-event shell parse coverage.
type ShellParseCounts struct {
	OK       int `json:"ok"`
	Degraded int `json:"degraded"`
	Unusable int `json:"unusable"`
}

// CoverageSummary is the run-wide coverage accounting.
type CoverageSummary struct {
	BaselineShellParse             ShellParseCounts `json:"baseline_shell_parse"`
	CandidateShellParse            ShellParseCounts `json:"candidate_shell_parse"`
	BaselineSequenceTrackerActive  bool             `json:"baseline_sequence_tracker_active"`
	CandidateSequenceTrackerActive bool             `json:"candidate_sequence_tracker_active"`
	Regressions                    int              `json:"regressions"`
	Improvements                   int              `json:"improvements"`
}

// CatalogSummary counts catalog-level differences.
type CatalogSummary struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	Changed int `json:"changed"`
}

// GateOutcome is the result of one requested gate. On a partial run every
// requested gate is "unchecked": no gate decision is proven.
type GateOutcome struct {
	Gate       Gate   `json:"gate"`
	Outcome    string `json:"outcome"`
	Violations int    `json:"violations"`
}

// Stopping identifies the fixture line and reason a partial run stopped.
type Stopping struct {
	FixtureLine int    `json:"fixture_line"`
	Reason      string `json:"reason"`
}

// Summary is the terminal object of the comparison stream.
type Summary struct {
	Type                          string          `json:"type"`
	SchemaVersion                 string          `json:"schema_version"`
	Status                        string          `json:"status"`
	Evaluation                    string          `json:"evaluation"`
	GateOutcome                   string          `json:"gate_outcome"`
	EventsCompared                int             `json:"events_compared"`
	EventsWithChanges             int             `json:"events_with_changes"`
	BaselineRules                 int             `json:"baseline_rules"`
	CandidateRules                int             `json:"candidate_rules"`
	BaselineEnforceEligibleRules  int             `json:"baseline_enforce_eligible_rules"`
	CandidateEnforceEligibleRules int             `json:"candidate_enforce_eligible_rules"`
	BaselineMatches               int             `json:"baseline_matches"`
	CandidateMatches              int             `json:"candidate_matches"`
	BaselineFindings              int             `json:"baseline_findings"`
	CandidateFindings             int             `json:"candidate_findings"`
	UnchangedMatches              int             `json:"unchanged_matches"`
	MatchesAdded                  int             `json:"matches_added"`
	MatchesRemoved                int             `json:"matches_removed"`
	FindingsAdded                 int             `json:"findings_added"`
	FindingsRemoved               int             `json:"findings_removed"`
	EnforcementAdded              int             `json:"enforcement_added"`
	EnforcementRemoved            int             `json:"enforcement_removed"`
	VersionChanges                int             `json:"version_changes"`
	SeverityChanges               int             `json:"severity_changes"`
	Catalog                       CatalogSummary  `json:"catalog"`
	Coverage                      CoverageSummary `json:"coverage"`
	Gates                         []GateOutcome   `json:"gates,omitempty"`
	StoppedAt                     *Stopping       `json:"stopped_at,omitempty"`
	NumbatVersion                 string          `json:"numbat_version"`
	RecordSchema                  string          `json:"record_schema"`
}

// Sink receives streamed comparison records. Returning a non-nil error stops
// the comparison immediately; Compare wraps it in *SinkError and stops reading
// the fixture. A nil Sink runs the comparison for its summary only.
type Sink interface {
	CatalogChange(CatalogChange) error
	Event(EventResult) error
}

// SinkError wraps a Sink callback failure so callers can distinguish output
// delivery failures from analysis results.
type SinkError struct {
	Err error
}

func (e *SinkError) Error() string { return e.Err.Error() }

// Unwrap exposes the underlying write error.
func (e *SinkError) Unwrap() error { return e.Err }

// severityRank orders severities low to high; unknown values rank below info.
func severityRank(severity string) int {
	switch severity {
	case model.SeverityInfo:
		return 1
	case model.SeverityLow:
		return 2
	case model.SeverityMedium:
		return 3
	case model.SeverityHigh:
		return 4
	case model.SeverityCritical:
		return 5
	default:
		return 0
	}
}

// shellParseRank orders coverage health: ok < degraded < unusable.
func shellParseRank(value string) int {
	switch value {
	case ShellParseOK:
		return 0
	case ShellParseDegraded:
		return 1
	case ShellParseUnusable:
		return 2
	default:
		return 3
	}
}

// Shell parse coverage values (mirroring rules-test-result.v1).
const (
	ShellParseOK       = "ok"
	ShellParseDegraded = "degraded"
	ShellParseUnusable = "unusable"
)
