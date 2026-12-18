package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/perplexityai/numbat/rules"
)

// TestCheckedInCatalogIsCurrent fails when rule YAML changed without regenerating
// the menu bar app's copy.
func TestCheckedInCatalogIsCurrent(t *testing.T) {
	want, err := render(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../Sources/NumbatBarCore/Resources/rule-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("rule-catalog.json is stale; run: go run ./macos/NumbatBar/tools/rulecatalog > macos/NumbatBar/Sources/NumbatBarCore/Resources/rule-catalog.json")
	}
}
