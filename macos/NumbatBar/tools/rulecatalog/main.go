// Command rulecatalog writes the human-facing metadata of numbat's built-in
// rules (id, title, description, severity) as JSON for the NumbatBar menu bar
// app, which shows it next to findings. The YAML catalog stays authoritative;
// rerun this after rules change:
//
//	go run ./macos/NumbatBar/tools/rulecatalog > macos/NumbatBar/Sources/NumbatBarCore/Resources/rule-catalog.json
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/perplexityai/numbat/rules"
	"go.yaml.in/yaml/v3"
)

type entry struct {
	ID          string `yaml:"id" json:"id"`
	Title       string `yaml:"title" json:"title"`
	Description string `yaml:"description" json:"description"`
	Severity    string `yaml:"severity" json:"severity"`
}

func main() {
	out, err := render(rules.FS)
	if err == nil {
		_, err = os.Stdout.Write(out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rulecatalog:", err)
		os.Exit(1)
	}
}

// render returns the catalog JSON for every rule YAML in fsys, sorted by id.
func render(fsys fs.FS) ([]byte, error) {
	var catalog []entry
	err := fs.WalkDir(fsys, rules.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		raw, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		var e entry
		if err := yaml.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		e.Description = strings.Join(strings.Fields(e.Description), " ")
		catalog = append(catalog, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(catalog, func(i, j int) bool { return catalog[i].ID < catalog[j].ID })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(catalog); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
