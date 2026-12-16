//go:build unix

package main

import (
	"bytes"
	"fmt"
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
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte("removed rotated file")) {
		t.Fatalf("missing prune diagnostic: %q, %v", data, err)
	}
}

func TestEnforceBulkPruneKeepsRecords(t *testing.T) {
	args, path := listenArgs(t)
	for i := range 100 {
		if err := os.WriteFile(fmt.Sprintf("%s.%019d", path, i), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args = append(args, "--output-file-max-bytes", "1", "--output-file-keep", "2")
	var stdout, stderr bytes.Buffer
	if code := run(args, strings.NewReader(listenDenyPayload), &stdout, &stderr); code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), `"block":true`) {
		t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
	segments, err := filepath.Glob(path + ".*")
	if err != nil || len(segments) != 2 {
		t.Fatalf("segments = %v, %v", segments, err)
	}
	enforcementRecord(t, readHookRecords(t, segments[1]))
	if records := readHookRecords(t, path); len(records) != 1 || !strings.Contains(fmt.Sprint(records[0]["message"]), "removed rotated files: 100") {
		t.Fatalf("summary = %v", records)
	}
}

func TestEnforceRotationWithoutDirectoryRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can list mode 0311 directories")
	}
	args, _ := listenArgs(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "records.ndjson")
	if err := os.Chmod(dir, 0o311); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
	args = append(args, "--output-file", path, "--output-file-max-bytes", "1")
	var stdout, stderr bytes.Buffer
	if code := run(args, strings.NewReader(listenDenyPayload), &stdout, &stderr); code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), `"block":true`) {
		t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Count(data, []byte(`"record_type":"diagnostic"`)) != 1 || !bytes.Contains(data, []byte("file sink: rotate")) {
		t.Fatalf("records = %q, %v", data, err)
	}
}
