package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGeneratedPiPreToolStream(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stub numbat executable uses a Unix shebang")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	tests := []struct {
		name, want, log string
		batches         [][]string
		shutdown        bool
	}{
		{name: "deny blocks", batches: [][]string{{"deny"}}, want: "block", log: "start\n"},
		{name: "allow passes", batches: [][]string{{"allow"}}, want: "allow", log: "start\n"},
		{name: "unawaited calls answered in order", batches: [][]string{{"deny", "allow", "deny"}}, want: "block allow block", log: "start\n"},
		{name: "unreadable reply allows", batches: [][]string{{"garbage"}, {"deny"}}, want: "allow block", log: "start\n"},
		{name: "exit before reply allows and restarts", batches: [][]string{{"exit"}, {"deny"}}, want: "allow block", log: "start\nstart\n"},
		{name: "session shutdown stops stub", batches: [][]string{{"allow"}}, shutdown: true, want: "allow", log: "start\nterm\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "stub.log")
			stub := filepath.Join(dir, "numbat")
			if err := os.WriteFile(stub, []byte(fmt.Sprintf(piStreamStub, node, logPath)), 0o700); err != nil {
				t.Fatal(err)
			}
			source := strings.Replace(piPluginSourceWithArgs(stub, nil, true), "export default function (pi)", "function install(pi)", 1)
			path := filepath.Join(dir, "plugin.mjs")
			if err := os.WriteFile(path, []byte(source+piStreamHarness), 0o600); err != nil {
				t.Fatal(err)
			}
			batches, err := json.Marshal(tt.batches)
			if err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(node, path, string(batches), fmt.Sprint(tt.shutdown)).CombinedOutput()
			if err != nil {
				t.Fatalf("Node harness: %v\n%s", err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tt.want {
				t.Errorf("results = %q, want %q", got, tt.want)
			}
			if got := readTestFile(t, logPath); got != tt.log {
				t.Errorf("stub log = %q, want %q", got, tt.log)
			}
		})
	}
}

const piStreamStub = `#!%s
const fs = require("node:fs");
fs.appendFileSync(%q, "start\n");
process.on("SIGTERM", () => { fs.appendFileSync(%[2]q, "term\n"); process.exit(0); });
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  const command = JSON.parse(line).tool_input.command;
  if (command === "exit") process.exit(0);
  process.stdout.write({ deny: "{\"block\":true,\"reason\":\"r\"}\n", allow: "{}\n" }[command] ?? "garbage\n");
});
`

const piStreamHarness = `
forward = () => {};
const handlers = new Map();
install({ on(name, handler) { handlers.set(name, handler); } });
const ctx = { cwd: "/w", sessionManager: { getSessionId() { return "s1"; } } };
const call = (command) => handlers.get("tool_call")({ toolCallId: command, toolName: "bash", input: { command } }, ctx);
const results = [];
for (const batch of JSON.parse(process.argv[2])) {
  for (const result of await Promise.all(batch.map(call))) results.push(result?.block === true ? "block" : "allow");
}
if (process.argv[3] === "true") {
  const child = typeof stream === "undefined" ? undefined : stream?.child;
  const exited = new Promise((resolve) => (child ? child.once("exit", resolve).ref() : resolve()));
  await handlers.get("session_shutdown")({ reason: "quit" }, ctx);
  await exited;
}
process.stdout.write(results.join(" "));
`
