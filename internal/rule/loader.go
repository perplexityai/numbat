package rule

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// maxRuleFileSize caps a single rule file to keep loading bounded against a
// malformed or hostile rule file on disk.
const maxRuleFileSize = 4 * 1024 * 1024

// LoadSource decodes one YAML rule file from r. The public file format is one
// top-level Rule per file; the returned Source is only the internal container the
// engine uses for source labeling. LoadSource does not compile rules; pass the
// result to NewEngine for strict compilation.
func LoadSource(reader io.Reader, name string) (Source, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxRuleFileSize+1))
	if err != nil {
		return Source{}, fmt.Errorf("read rule file %q: %w", name, err)
	}
	if len(data) > maxRuleFileSize {
		return Source{}, fmt.Errorf("read rule file %q: exceeds %d bytes", name, maxRuleFileSize)
	}

	if err := rejectNonSingleRuleShape(data, name); err != nil {
		return Source{}, err
	}
	var rule Rule
	if err := decodeRuleYAML(data, name, &rule); err != nil {
		return Source{}, err
	}
	if err := validateRuleVersion(rule, name); err != nil {
		return Source{}, err
	}
	return Source{
		Name:  strings.TrimSuffix(filepath.Base(name), filepath.Ext(name)),
		Rules: []Rule{rule},
	}, nil
}

func rejectNonSingleRuleShape(data []byte, name string) error {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("decode rule file %q: %w", name, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("decode rule file %q: multiple YAML documents are not supported", name)
		}
		return fmt.Errorf("decode rule file %q: %w", name, err)
	}
	keys := topLevelKeys(&doc)
	if _, hasRules := keys["rules"]; hasRules {
		return fmt.Errorf("decode rule file %q: top-level rules is not supported; use one rule per file", name)
	}
	if _, hasName := keys["name"]; hasName {
		return fmt.Errorf("decode rule file %q: top-level name is not supported; use one rule per file", name)
	}
	return nil
}

func topLevelKeys(doc *yaml.Node) map[string]struct{} {
	keys := map[string]struct{}{}
	node := doc
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	if node.Kind != yaml.MappingNode {
		return keys
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		keys[node.Content[i].Value] = struct{}{}
	}
	return keys
}

func decodeRuleYAML(data []byte, name string, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode rule file %q: %w", name, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("decode rule file %q: multiple YAML documents are not supported", name)
		}
		return fmt.Errorf("decode rule file %q: %w", name, err)
	}
	return nil
}

func validateRuleVersion(r Rule, sourceName string) error {
	if strings.TrimSpace(r.Version) != "" {
		return nil
	}
	id := strings.TrimSpace(r.ID)
	if id == "" {
		id = "<missing id>"
	}
	return fmt.Errorf("rule file %q rule %s: missing version", sourceName, id)
}

// IsRuleTestFile reports whether path follows the companion test filename
// convention used by `numbat rules check`.
func IsRuleTestFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".yaml" && ext != ".yml" {
		return false
	}
	base := strings.TrimSuffix(filepath.Base(path), ext)
	return strings.HasSuffix(base, "_tests")
}

// LoadSourcesFS loads every rule file RuleFilePathsFS lists under dir in fsys,
// in that order. It is the shared entry point for both embedded built-in files
// and operator-supplied rule directories.
func LoadSourcesFS(fsys fs.FS, dir string) ([]Source, error) {
	paths, err := RuleFilePathsFS(fsys, dir)
	if err != nil {
		return nil, err
	}

	sources := make([]Source, 0, len(paths))
	for p := range slices.Values(paths) {
		f, err := fsys.Open(p)
		if err != nil {
			return nil, fmt.Errorf("open rule file %q: %w", p, err)
		}
		source, decErr := LoadSource(f, p)
		closeErr := f.Close()
		if decErr != nil || closeErr != nil {
			return nil, errors.Join(decErr, closeErr)
		}
		source.Path = p
		sources = append(sources, source)
	}
	return sources, nil
}

// ConfigMapDataDir is the name of the symlink a Kubernetes ConfigMap or Secret
// volume points at its current revision directory.
const ConfigMapDataDir = "..data"

// RuleFilePathsFS returns the fsys paths of the *.yaml and *.yml rule files
// under dir, excluding companion test files, sorted lexically. Directories
// below the walk root whose names start with "." are skipped. When dir holds a
// ConfigMapDataDir symlink to a directory inside dir, as a Kubernetes
// ConfigMap or Secret volume does, only the tree under dir/..data is walked so
// each projected file, flat or nested, is listed once under that prefix. The
// ..data symlink must name a sibling directory of dir/..data by a single path
// element, and that directory must not itself be a symlink; any other target
// is an error, as is a symlink anywhere in the tree under dir/..data.
func RuleFilePathsFS(fsys fs.FS, dir string) ([]string, error) {
	return ruleTreePaths(fsys, dir, func(p string) bool { return !IsRuleTestFile(p) })
}

// RuleTestFilePathsFS returns the fsys paths of the companion test files under
// dir, sorted lexically, walking the same tree RuleFilePathsFS walks.
func RuleTestFilePathsFS(fsys fs.FS, dir string) ([]string, error) {
	return ruleTreePaths(fsys, dir, IsRuleTestFile)
}

func ruleTreePaths(fsys fs.FS, dir string, keep func(string) bool) ([]string, error) {
	root, projected, err := ruleTreeRoot(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("walk rules %q: %w", dir, err)
	}
	var paths []string
	walkErr := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if projected && d.Type() == fs.ModeSymlink {
			return fmt.Errorf("symlink %q inside %s projection may resolve outside the rules directory", p, ConfigMapDataDir)
		}
		if d.IsDir() {
			if p != root && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		switch strings.ToLower(path.Ext(p)) {
		case ".yaml", ".yml":
			if keep(p) {
				paths = append(paths, p)
			}
		}
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk rules %q: %w", dir, walkErr)
	}
	sort.Strings(paths)
	return paths, nil
}

func ruleTreeRoot(fsys fs.FS, dir string) (string, bool, error) {
	data := path.Join(dir, ConfigMapDataDir)
	info, err := fs.Lstat(fsys, data)
	if errors.Is(err, fs.ErrNotExist) {
		return dir, false, nil
	}
	if err != nil {
		return "", false, err
	}
	if info.Mode().Type() != fs.ModeSymlink {
		return dir, false, nil
	}
	target, err := fs.ReadLink(fsys, data)
	if err != nil {
		return "", false, err
	}
	revision := filepath.ToSlash(target)
	if filepath.IsAbs(target) || !fs.ValidPath(revision) || revision == "." || strings.Contains(revision, "/") {
		return "", false, fmt.Errorf("%s -> %q resolves outside the rules directory", ConfigMapDataDir, target)
	}
	revInfo, err := fs.Lstat(fsys, path.Join(dir, revision))
	if err != nil {
		return "", false, fmt.Errorf("%s -> %q: %w", ConfigMapDataDir, target, err)
	}
	if revInfo.Mode().Type() == fs.ModeSymlink {
		return "", false, fmt.Errorf("%s -> %q resolves outside the rules directory", ConfigMapDataDir, target)
	}
	if !revInfo.IsDir() {
		return "", false, fmt.Errorf("%s -> %q is not a directory", ConfigMapDataDir, target)
	}
	return data, true, nil
}
