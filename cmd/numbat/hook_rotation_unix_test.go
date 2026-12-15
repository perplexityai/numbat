//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnforceRotationDiagnosticsStayInSink(t *testing.T) {
	dir := t.TempDir()
	setTestHome(t, dir)
	path := filepath.Join(dir, "records.ndjson")
	if err := os.WriteFile(path+".0000000000000000001", []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--agent", "kiro", "--enforce", "--output", "file", "--output-file", path,
		"--emit", "all", "--output-file-max-bytes", "1", "--output-file-keep", "1",
	}
	var stdout, stderr bytes.Buffer
	payload := `{"session_id":"s1","tool_name":"execute_bash","tool_input":{"command":"pwd"}}`
	if code := runHookEvent("pre-tool", args, strings.NewReader(payload), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
	}
	segments, err := filepath.Glob(path + ".*")
	if err != nil || len(segments) != 1 {
		t.Fatalf("segments = %v, %v", segments, err)
	}
	data, err := os.ReadFile(segments[0])
	if err != nil || !bytes.Contains(data, []byte("removed rotated file")) {
		t.Fatalf("missing prune diagnostic: %q, %v", data, err)
	}
}
