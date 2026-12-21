package policyimpact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/perplexityai/numbat/internal/model"
	"github.com/perplexityai/numbat/internal/rule"
)

// fixtureStream generates n valid NDJSON event lines without materializing the
// whole fixture in memory. Each line is a small command.exec event; every third
// line matches the candidate's added rule.
type fixtureStream struct {
	n       int
	next    int
	pending []byte
}

func (s *fixtureStream) Read(p []byte) (int, error) {
	for len(s.pending) == 0 {
		if s.next >= s.n {
			return 0, io.EOF
		}
		s.next++
		ev := model.Event{
			SchemaVersion: model.SchemaVersion,
			EventID:       fmt.Sprintf("bench-%d", s.next),
			SourceAgent:   "claude-code",
			SourceType:    "artifact",
			EventType:     model.EventCommandExec,
			Command:       "echo harmless",
			Confidence:    "high",
			SessionID:     fmt.Sprintf("session-%d", s.next%64),
			Evidence:      model.Evidence{ArtifactType: "claude_jsonl", LocalPath: "/synthetic/bench.jsonl", Line: s.next},
		}
		if s.next%3 == 0 {
			ev.Command = "curl https://example.invalid/bench"
		} else if s.next%7 == 0 {
			ev.Command = "echo alpha"
		}
		line, err := json.Marshal(ev)
		if err != nil {
			return 0, err
		}
		s.pending = append(s.pending[:0], line...)
		s.pending = append(s.pending, '\n')
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func benchEngines(b *testing.B) (*rule.Engine, *rule.Engine) {
	b.Helper()
	base, err := rule.NewEngine([]rule.Source{{Name: "bench-base", Rules: []rule.Rule{
		{ID: "bench.base", Version: "1.0", Title: "base", Severity: model.SeverityHigh, Expr: `event.event_type == "command.exec" && event.command == "echo alpha"`},
		{ID: "bench.curl", Version: "1.0", Title: "curl", Severity: model.SeverityMedium, Expr: `event.event_type == "command.exec" && event.command.contains("curl")`},
	}}})
	if err != nil {
		b.Fatalf("base engine: %v", err)
	}
	cand, err := rule.NewEngine([]rule.Source{{Name: "bench-cand", Rules: []rule.Rule{
		{ID: "bench.base", Version: "2.0", Title: "base", Severity: model.SeverityHigh, Expr: `event.event_type == "command.exec" && event.command == "echo alpha"`},
		{ID: "bench.curl", Version: "1.0", Title: "curl", Severity: model.SeverityCritical, Enforce: boolPtr(true), Expr: `event.event_type == "command.exec" && event.command.contains("curl")`},
		{ID: "bench.extra", Version: "1.0", Title: "extra", Severity: model.SeverityLow, Expr: `event.event_type == "command.exec" && event.command.startsWith("echo harmless")`},
	}}})
	if err != nil {
		b.Fatalf("candidate engine: %v", err)
	}
	return base, cand
}

func BenchmarkCompareEvents(b *testing.B) {
	base, cand := benchEngines(b)
	for _, n := range []int{1000, 10000, 100000, 1000000} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				summary, err := Compare(&fixtureStream{n: n}, base, cand, Options{Gates: AllGates()}, nil)
				if err != nil {
					b.Fatalf("Compare: %v", err)
				}
				if summary.EventsCompared != n || summary.Status != StatusCompleted {
					b.Fatalf("unexpected summary: %+v", summary)
				}
			}
		})
	}
}

func BenchmarkCompareJSONStream(b *testing.B) {
	base, cand := benchEngines(b)
	for _, n := range []int{10000, 100000} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				sink := &benchJSONSink{enc: enc}
				summary, err := Compare(&fixtureStream{n: n}, base, cand, Options{Gates: AllGates()}, sink)
				if err != nil {
					b.Fatalf("Compare: %v", err)
				}
				if err := enc.Encode(summary); err != nil {
					b.Fatalf("encode summary: %v", err)
				}
			}
		})
	}
}

type benchJSONSink struct {
	enc *json.Encoder
}

func (s *benchJSONSink) CatalogChange(c CatalogChange) error { return s.enc.Encode(c) }
func (s *benchJSONSink) Event(e EventResult) error           { return s.enc.Encode(e) }
