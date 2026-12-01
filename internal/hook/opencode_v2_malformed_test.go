package hook

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The OpenCode 2.x plugin consumes host events through one long-lived
// for-await loop, where the V1 plugin received one callback per event. That
// makes a single thrown error capable of ending the loop and silencing every
// later assistant/session event for the rest of the process. The plugin guards
// each event, so a malformed event is dropped and the stream keeps flowing.
// This drives the real generated plugin under Node and asserts that an event
// the handler cannot process is followed by a correctly forwarded one.
func TestOpenCodeV2PluginSurvivesMalformedEvent(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	src := openCodePluginSourceWithArgs("numbat", nil)
	src = strings.Replace(src, "export default {", "const plugin = {", 1) + "\nexport default plugin;\n"
	path := filepath.Join(t.TempDir(), "plugin.mjs")
	if err := os.WriteFile(path, []byte(src+openCodeV2MalformedEventHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, path).CombinedOutput()
	if err != nil {
		t.Fatalf("Node harness: %v\n%s", err, out)
	}
	const marker = "NUMBAT_RESULT="
	line := strings.TrimSpace(string(out))
	if !strings.HasPrefix(line, marker) {
		t.Fatalf("Node harness result = %q", out)
	}
	var calls []struct {
		Lifecycle string `json:"lifecycle"`
		Payload   struct {
			SessionID string `json:"sessionID"`
		} `json:"payload"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, marker)), &calls); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0].Lifecycle != "session-start" || calls[0].Payload.SessionID != "s1" ||
		calls[1].Lifecycle != "session-end" || calls[1].Payload.SessionID != "s2" {
		t.Fatalf("a malformed event stopped the stream: calls = %+v", calls)
	}
}

const openCodeV2MalformedEventHarness = `
const captured = [];
forward = (lifecycle, payload) => captured.push({ lifecycle, payload });

const hooks = new Map();
const addHook = () => async (name, handler) => { hooks.set(name, handler); return { dispose: async () => {} }; };
const queue = [];
let notify = () => {};
const pushed = () => new Promise((resolve) => { notify = resolve; });
const eventStream = {
  [Symbol.asyncIterator]: async function* () {
    for (;;) {
      while (queue.length) yield queue.shift();
      await pushed();
    }
  },
};
const emit = (event) => { queue.push(event); notify(); };
const ctx = {
  location: { directory: "/workspace" },
  session: { hook: addHook() },
  tool: { hook: addHook() },
  event: { subscribe: ({ signal }) => eventStream },
};
const cleanup = await plugin.setup(ctx);

await emit({ type: "session.created", properties: { info: { id: "s1", directory: "/workspace" } } });
// Malformed: an assistant message whose time accessor throws when the handler
// reads it. This is a real throw inside handleEvent (verified: the handler
// dereferences info.time.completed), not merely an unexpected shape. It must
// be dropped by the per-event guard, not end the consumer.
const poison = { id: "poison", role: "assistant", sessionID: "s1" };
Object.defineProperty(poison, "time", { get() { throw new Error("boom"); } });
await emit({ type: "message.updated", properties: { info: poison } });
await emit({ type: "session.deleted", properties: { info: { id: "s2" } } });

for (let i = 0; i < 100 && captured.length < 2; i++) {
  await new Promise((resolve) => setTimeout(resolve, 10));
}
await cleanup();
process.stdout.write("NUMBAT_RESULT=" + JSON.stringify(captured));
`
