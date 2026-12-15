package hook

import (
	"cmp"
	"encoding/json"
	"errors"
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
	tests := []struct {
		name, bin, want, log, skip string
		batches                    [][]string
		shutdown                   bool
	}{
		{name: "deny blocks", batches: [][]string{{"deny"}}, want: "block", log: "start\n"},
		{name: "allow passes", batches: [][]string{{"allow"}}, want: "allow", log: "start\n"},
		{name: "unawaited calls answered in order", batches: [][]string{{"deny", "allow", "allow"}}, want: "block allow allow", log: "start\n"},
		{name: "unreadable reply allows", batches: [][]string{{"garbage"}, {"deny"}}, want: "allow block", log: "start\n"},
		{name: "exit before reply allows and restarts", batches: [][]string{{"exit"}, {"deny"}}, want: "allow block", log: "start\nstart\n"},
		{name: "unsolicited reply restarts", batches: [][]string{{"extra"}, {"allow"}}, want: "allow allow", log: "start\nstart\n"},
		{name: "closed stdin allows", skip: "bun", batches: [][]string{{"close"}, {"allow"}}, want: "allow allow", log: "start\n"},
		{name: "oversized reply line allows", batches: [][]string{{"huge"}}, want: "allow", log: "start\n"},
		{name: "oversized partial reply restarts", batches: [][]string{{"flood"}, {"deny"}}, want: "allow block", log: "start\nstart\n"},
		{name: "sync stdin write throw stops stream and restarts", batches: [][]string{{"allow"}, {"throw"}, {"deny"}}, want: "allow allow block", log: "start\nstart\n"},
		{name: "missing binary allows", bin: "missing", batches: [][]string{{"deny"}}, want: "allow"},
		{name: "tool result uses its own stream and never blocks", batches: [][]string{{"result"}, {"deny"}}, want: "allow block", log: "start\nstart\n"},
		{name: "session shutdown kills stub", batches: [][]string{{"allow"}}, shutdown: true, want: "allow SIGKILL", log: "start\n"},
	}
	for _, name := range []string{"node", "bun"} {
		host, err := exec.LookPath(name)
		for _, tt := range tests {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				if err != nil || tt.skip == name {
					t.Skip(name + " is not installed or does not report EPIPE")
				}
				dir := t.TempDir()
				logPath := filepath.Join(dir, "stub.log")
				stub := filepath.Join(dir, "numbat")
				if err := os.WriteFile(stub, []byte(fmt.Sprintf(piStreamStub, host, logPath)), 0o700); err != nil {
					t.Fatal(err)
				}
				source := strings.Replace(piPluginSourceWithArgs(filepath.Join(dir, cmp.Or(tt.bin, "numbat")), nil, true), "export default function (pi)", "function install(pi)", 1)
				path := filepath.Join(dir, "plugin.mjs")
				if err := os.WriteFile(path, []byte(source+piStreamHarness), 0o600); err != nil {
					t.Fatal(err)
				}
				batches, err := json.Marshal(tt.batches)
				if err != nil {
					t.Fatal(err)
				}
				out, err := exec.Command(host, path, string(batches), fmt.Sprint(tt.shutdown)).CombinedOutput()
				if err != nil {
					t.Fatalf("%s harness: %v\n%s", name, err, out)
				}
				if got := strings.TrimSpace(string(out)); got != tt.want {
					t.Errorf("results = %q, want %q", got, tt.want)
				}
				got, err := os.ReadFile(logPath)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				if string(got) != tt.log {
					t.Errorf("stub log = %q, want %q", got, tt.log)
				}
			})
		}
	}
}

const piStreamStub = `#!%s
const fs = require("node:fs");
if (!process.argv.includes("--stream")) process.exit(1);
fs.appendFileSync(%q, "start\n");
const deny = '{"block":true,"reason":"r"}\n';
const replies = { deny, result: deny, allow: "{}\n", extra: "{}\n" + deny, huge: deny.replace(':"r"', ':"' + "r".repeat(1 << 20) + '"'), flood: "x".repeat(2 << 20) };
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  const command = JSON.parse(line).tool_input.command;
  if (command === "exit") process.exit(0);
  if (command === "close") {
    process.stdin.destroy();
    fs.closeSync(0);
    setInterval(() => {}, 1 << 30);
  }
  process.stdout.write(replies[command] ?? "garbage\n");
});
`

const piStreamHarness = `
forward = () => {};
const handlers = new Map();
install({ on(name, handler) { handlers.set(name, handler); } });
const ctx = { cwd: "/w", sessionManager: { getSessionId() { return "s1"; } } };
const call = (command) => {
  if (command === "throw") {
    const stdin = streams["pre-tool"].child.stdin;
    const orig = stdin.write.bind(stdin);
    stdin.write = (...args) => {
      stdin.write = orig;
      throw new Error("sync write failure");
    };
  }
  return handlers.get(command === "result" ? "tool_result" : "tool_call")({ toolCallId: command, toolName: "bash", input: { command } }, ctx);
};
const results = [];
const realSetTimeout = setTimeout;
globalThis.setTimeout = (fn, ms) => realSetTimeout(() => {
  results.push("deadline");
  fn();
}, ms);
for (const batch of JSON.parse(process.argv[2])) {
  for (const result of await Promise.all(batch.map(call))) results.push(result?.block === true ? "block" : "allow");
}
if (process.argv[3] === "true") {
  const child = streams["pre-tool"]?.child;
  const exited = new Promise((resolve) => (child ? child.once("exit", (_, signal) => resolve(signal)).ref() : resolve("none")));
  await handlers.get("session_shutdown")({ reason: "quit" }, ctx);
  results.push(await exited);
}
process.stdout.write(results.join(" "));
`
