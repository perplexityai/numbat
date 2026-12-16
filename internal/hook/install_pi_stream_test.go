package hook

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
		shutdown                   string
		deadlineMS                 int
	}{
		{name: "deny blocks", batches: [][]string{{"deny"}}, want: "block", log: "start\n"},
		{name: "allow passes", batches: [][]string{{"allow"}}, want: "allow", log: "start\n"},
		{name: "unawaited calls answered in order", batches: [][]string{{"deny", "allow", "allow"}}, want: "block allow allow", log: "start\n"},
		{name: "interleaved parallel calls and results reach right callers before next turn", batches: [][]string{{"deny1", "result-record", "allow", "deny2", "result"}, {"next-turn"}}, want: "block:r1 allow allow block:r2 allow allow", log: "start\nstart\nresult-recorded\nnext-turn\n"},
		{name: "unreadable reply allows", batches: [][]string{{"garbage"}, {"deny"}}, want: "allow block", log: "start\n"},
		{name: "exit before reply allows and restarts", batches: [][]string{{"exit"}, {"deny"}}, want: "allow block", log: "start\nstart\n"},
		{name: "unsolicited reply restarts", batches: [][]string{{"extra"}, {"allow"}}, want: "allow allow", log: "start\nstart\n"},
		{name: "closed stdin allows", skip: "bun", batches: [][]string{{"close"}, {"allow"}}, want: "allow allow", log: "start\n"},
		{name: "oversized reply line allows", batches: [][]string{{"huge"}}, want: "allow", log: "start\n"},
		{name: "oversized partial reply restarts", batches: [][]string{{"flood"}, {"deny"}}, want: "allow block", log: "start\nstart\n"},
		{name: "sync stdin write throw stops stream and restarts", batches: [][]string{{"allow"}, {"throw"}, {"deny"}}, want: "allow allow block", log: "start\nstart\n"},
		{name: "missing binary allows", bin: "missing", batches: [][]string{{"deny"}}, want: "allow"},
		{name: "tool result uses its own stream and never blocks", batches: [][]string{{"result"}, {"deny"}}, want: "allow block", log: "start\nstart\n"},
		{name: "session shutdown ends stdin for clean exit", batches: [][]string{{"allow"}}, shutdown: "pre-tool", want: "allow 0", log: "start\n"},
		{name: "session shutdown lets in-flight tool result finish", shutdown: "inflight-result", want: "allow 0", log: "start\nflushed\n"},
		{name: "session shutdown falls back to SIGKILL when stub ignores EOF", batches: [][]string{{"hang"}}, shutdown: "pre-tool", deadlineMS: 100, want: "allow deadline SIGKILL", log: "start\n"},
		{name: "session shutdown kills stalled stub before host exits", batches: [][]string{{"hang"}}, shutdown: "detached-hang", deadlineMS: 100, want: "allow deadline", log: "start\n"},
		{name: "abrupt host exit kills closing stub", batches: [][]string{{"hang"}}, shutdown: "abrupt-exit", want: "allow", log: "start\n"},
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
				pidPath := filepath.Join(dir, "stub.pid")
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
				cmd := exec.Command(host, path, string(batches), tt.shutdown, strconv.Itoa(tt.deadlineMS), pidPath)
				var stdout, stderr bytes.Buffer
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				if err := cmd.Run(); err != nil {
					t.Fatalf("%s harness: %v\nstdout:\n%s\nstderr:\n%s", name, err, stdout.Bytes(), stderr.Bytes())
				}
				if tt.shutdown == "detached-hang" || tt.shutdown == "abrupt-exit" {
					pidData, err := os.ReadFile(pidPath)
					if err != nil {
						t.Fatalf("read stub pid: %v", err)
					}
					pidStr := string(bytes.TrimSpace(pidData))
					check, err := exec.Command(host, "-e", piPIDDeadCheck, pidStr).CombinedOutput()
					if err != nil {
						t.Errorf("stalled stub pid %s outlived host exit: %v\n%s", pidStr, err, check)
					}
				}
				if got := string(bytes.TrimSpace(stdout.Bytes())); got != tt.want {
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
const logPath = %q;
fs.appendFileSync(logPath, "start\n");
const deny = '{"block":true,"reason":"r"}\n';
const replies = { deny, deny1: '{"block":true,"reason":"r1"}\n', deny2: '{"block":true,"reason":"r2"}\n', result: deny, allow: "{}\n", extra: "{}\n" + deny, huge: deny.replace(':"r"', ':"' + "r".repeat(1 << 20) + '"'), flood: "x".repeat(2 << 20) };
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  const command = JSON.parse(line).tool_input.command;
  if (command === "exit") process.exit(0);
  if (command === "hang") {
    setInterval(() => {}, 1 << 30);
    process.stdout.write("{}\n");
    return;
  }
  if (command === "flush") {
    setTimeout(() => {
      fs.appendFileSync(logPath, "flushed\n");
      process.stdout.write("{}\n");
    }, 50);
    return;
  }
  if (command === "result-record") {
    setTimeout(() => {
      fs.appendFileSync(logPath, "result-recorded\n");
      process.stdout.write("{}\n");
    }, 20);
    return;
  }
  if (command === "next-turn") {
    fs.appendFileSync(logPath, "next-turn\n");
    process.stdout.write("{}\n");
    return;
  }
  if (command === "close") {
    process.stdin.destroy();
    fs.closeSync(0);
    setInterval(() => {}, 1 << 30);
  }
  process.stdout.write(replies[command] ?? "garbage\n");
});
`

const piPIDDeadCheck = `
const pid = Number(process.argv[1]);
const deadline = Date.now() + 500;
const alive = () => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    if (e.code === "ESRCH") return false;
    throw e;
  }
};
const timer = setInterval(() => {
  if (!alive()) {
    clearInterval(timer);
    process.exit(0);
  }
  if (Date.now() >= deadline) {
    clearInterval(timer);
    try { process.kill(pid, "SIGKILL"); } catch (_) {}
    process.exit(1);
  }
}, 10);
`

const piStreamHarness = `
import { writeFileSync } from "node:fs";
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
  return handlers.get(command === "result" || command === "result-record" || command === "flush" ? "tool_result" : "tool_call")({ toolCallId: command, toolName: "bash", input: { command } }, ctx);
};
const results = [];
const realSetTimeout = setTimeout;
let shutdownDeadline = 0;
globalThis.setTimeout = (fn, ms) => realSetTimeout(() => {
  results.push("deadline");
  fn();
}, shutdownDeadline || ms);
for (const batch of JSON.parse(process.argv[2]) ?? []) {
  for (const result of await Promise.all(batch.map(call))) results.push(result?.block === true ? (result.reason === "r" ? "block" : "block:" + result.reason) : "allow");
}
const shutdown = process.argv[3];
shutdownDeadline = Number(process.argv[4]);
if (shutdown === "inflight-result") {
  const inflight = call("flush");
  const child = streams["post-tool"]?.child;
  const exited = new Promise((resolve) => (child ? child.once("exit", (code, signal) => resolve(signal ?? String(code))).ref() : resolve("none")));
  await handlers.get("session_shutdown")({ reason: "quit" }, ctx);
  const result = await inflight;
  results.push(result?.block === true ? "block" : "allow");
  results.push(await exited);
} else if (shutdown === "detached-hang") {
  const child = streams["pre-tool"]?.child;
  if (child?.pid) writeFileSync(process.argv[5], String(child.pid));
  await handlers.get("session_shutdown")({ reason: "quit" }, ctx);
} else if (shutdown === "abrupt-exit") {
  const child = streams["pre-tool"]?.child;
  if (child?.pid) writeFileSync(process.argv[5], String(child.pid));
  handlers.get("session_shutdown")({ reason: "quit" }, ctx);
  process.stdout.write(results.join(" "));
  process.exit(0);
} else if (shutdown) {
  const child = streams[shutdown]?.child;
  const exited = new Promise((resolve) => (child ? child.once("exit", (code, signal) => resolve(signal ?? String(code))).ref() : resolve("none")));
  await handlers.get("session_shutdown")({ reason: "quit" }, ctx);
  results.push(await exited);
}
process.stdout.write(results.join(" "));
`
