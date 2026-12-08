package main

import (
	"path/filepath"
	"strings"
	"testing"
)

const kiroEnvReadEnforceRule = `id: enforce_test.env_file_read
version: "1.0"
title: Environment file read
severity: high
enforce: true
expr: |
  event.event_type == "file.read" &&
  event.file_path.matches("(^|/)\\.env$")
`

// TestKiroReadToolEnforcement pins the deny decision for both Kiro file-read
// payload shapes: the v3 engine's read_file tool with a string path, and the
// 2.x fs_read tool with an operations list.
func TestKiroReadToolEnforcement(t *testing.T) {
	rulesDir := writeEnforceRuleFile(t, kiroEnvReadEnforceRule)
	tests := []struct {
		name     string
		payload  string
		exitCode int
	}{
		// Observed with Kiro CLI 3.9.0 --v3; the session id is replaced.
		{name: "v3 read_file", payload: `{"session_id":"t1","hook_event_name":"PreToolUse","cwd":"/work","tool_name":"read_file","tool_input":{"path":"/work/.env","offset":null,"limit":null}}`, exitCode: 2},
		{name: "v3 read_file unprotected path", payload: `{"session_id":"t1","hook_event_name":"PreToolUse","cwd":"/work","tool_name":"read_file","tool_input":{"path":"/work/README.md","offset":null,"limit":null}}`, exitCode: 0},
		{name: "2.x fs_read", payload: `{"session_id":"t1","hook_event_name":"PreToolUse","cwd":"/work","tool_name":"fs_read","tool_input":{"operations":[{"mode":"Line","path":"/work/.env"}]}}`, exitCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := filepath.Join(t.TempDir(), "findings.ndjson")
			out, errb, code := runCLIStdin(tc.payload, "hook", "pre-tool", "--agent", "kiro", "--enforce", "--rules-dir", rulesDir,
				"--output", "file", "--output-file", findings)
			if code != tc.exitCode {
				t.Fatalf("exit=%d want=%d stdout=%q stderr=%q", code, tc.exitCode, out, errb)
			}
			if tc.exitCode == 2 && (strings.TrimSpace(out) != "" || strings.TrimSpace(errb) != defaultDenyMessage) {
				t.Fatalf("exit-code deny stdout=%q stderr=%q", out, errb)
			}
		})
	}
}
