package rule

import (
	"strings"
	"testing"

	"github.com/perplexityai/numbat/internal/model"
)

func catalogRuleFor(t *testing.T, r Rule) CatalogRule {
	t.Helper()
	eng, err := NewEngine([]Source{{Name: "catalog-test", Rules: []Rule{r}}})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	catalog := eng.Catalog()
	if len(catalog) != 1 {
		t.Fatalf("Catalog() = %+v, want one rule", catalog)
	}
	return catalog[0]
}

func TestCatalogDefinitionFingerprintTracksEffectiveDefinitionWithoutSource(t *testing.T) {
	base := Rule{
		ID:       "test.rule",
		Version:  "1.0",
		Title:    "Rule title",
		Severity: model.SeverityHigh,
		Expr:     `event.event_type == "command.exec"`,
		Tags:     []string{"alpha"},
	}
	first := catalogRuleFor(t, base)
	if len(first.DefinitionFingerprint) != 64 || strings.Trim(first.DefinitionFingerprint, "0123456789abcdef") != "" {
		t.Fatalf("fingerprint = %q, want lowercase 64-hex", first.DefinitionFingerprint)
	}
	if strings.Contains(first.DefinitionFingerprint, "event.") || strings.Contains(first.DefinitionFingerprint, "command") {
		t.Fatal("fingerprint exposes CEL source")
	}
	again := catalogRuleFor(t, base)
	if again.DefinitionFingerprint != first.DefinitionFingerprint {
		t.Fatalf("fingerprint is not deterministic: %q != %q", first.DefinitionFingerprint, again.DefinitionFingerprint)
	}

	// Cosmetic metadata does not alter the definition digest.
	cosmetic := base
	cosmetic.Title = "Different title"
	cosmetic.Description = "different description"
	if got := catalogRuleFor(t, cosmetic).DefinitionFingerprint; got != first.DefinitionFingerprint {
		t.Fatalf("title/description changed fingerprint: %q != %q", got, first.DefinitionFingerprint)
	}

	// Source edits, including formatting-only edits, are deliberately visible:
	// the digest is a structural definition fingerprint, not semantic proof.
	edits := map[string]func(*Rule){
		"expr":         func(r *Rule) { r.Expr = `event.event_type == "command.exec" ` },
		"tag":          func(r *Rule) { r.Tags = []string{"beta"} },
		"deny_message": func(r *Rule) { r.DenyMessage = "denied" },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			changed := base
			changed.Tags = append([]string(nil), base.Tags...)
			edit(&changed)
			if got := catalogRuleFor(t, changed).DefinitionFingerprint; got == first.DefinitionFingerprint {
				t.Fatalf("%s edit did not change fingerprint %q", name, got)
			}
		})
	}
}

func TestCatalogSequenceFingerprintUsesEffectiveWindowAndSteps(t *testing.T) {
	base := Rule{
		ID:       "test.chain",
		Version:  "1.0",
		Title:    "Chain",
		Severity: model.SeverityHigh,
		Sequence: &SequenceSpec{
			Within:       "60s",
			WithinEvents: 8,
			Steps: []SequenceStep{
				{Expr: `event.event_type == "file.read"`},
				{Expr: `event.event_type == "file.write"`},
			},
		},
	}
	first := catalogRuleFor(t, base)
	if first.Mode != RuleModeSequence {
		t.Fatalf("mode = %q, want %q", first.Mode, RuleModeSequence)
	}

	// Equivalent duration spelling resolves to the same effective window.
	equivalent := base
	seq := *base.Sequence
	seq.Within = "1m"
	equivalent.Sequence = &seq
	if got := catalogRuleFor(t, equivalent).DefinitionFingerprint; got != first.DefinitionFingerprint {
		t.Fatalf("equivalent resolved window changed fingerprint: %q != %q", got, first.DefinitionFingerprint)
	}

	// Explicit max_matches: 1 equals the resolved default.
	defaultCap := base
	defaultSeq := *base.Sequence
	defaultSeq.MaxMatches = 1
	defaultCap.Sequence = &defaultSeq
	if got := catalogRuleFor(t, defaultCap).DefinitionFingerprint; got != first.DefinitionFingerprint {
		t.Fatalf("resolved default max_matches changed fingerprint: %q != %q", got, first.DefinitionFingerprint)
	}

	for name, edit := range map[string]func(*SequenceSpec){
		"within_events": func(s *SequenceSpec) { s.WithinEvents = 9 },
		"max_matches":   func(s *SequenceSpec) { s.MaxMatches = 2 },
		"step":          func(s *SequenceSpec) { s.Steps[1].Expr = `event.event_type == "file.delete"` },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			seq := *base.Sequence
			seq.Steps = append([]SequenceStep(nil), base.Sequence.Steps...)
			edit(&seq)
			changed.Sequence = &seq
			if got := catalogRuleFor(t, changed).DefinitionFingerprint; got == first.DefinitionFingerprint {
				t.Fatalf("%s edit did not change fingerprint %q", name, got)
			}
		})
	}
}
