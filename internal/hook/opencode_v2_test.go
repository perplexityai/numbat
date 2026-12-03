package hook

import (
	"strings"
	"testing"

	"github.com/perplexityai/numbat/internal/model"
)

// OpenCode 2.x renamed its shell tool from "bash" to "shell" and sends the same
// { command } input. Before this, openCodeToolFamily knew only "bash", so every
// V2 shell call fell through to the generic tool.call vocabulary and command
// rules never fired (file.write rules kept working, which hid the gap). The V1
// name must keep working: 1.x hosts still send "bash".
// https://github.com/perplexityai/numbat/issues/109
func TestMapOpenCodeV2ShellToolClassifiesAsCommand(t *testing.T) {
	for _, tool := range []string{"bash", "shell"} {
		t.Run(tool, func(t *testing.T) {
			pre := Map(LifecycleOpenCodePreTool, AgentOpenCode, model.AgentOpenCode, "e",
				oc(tool, map[string]any{"command": "cat .env"}, nil))
			if pre.EventType != model.EventCommandExec {
				t.Fatalf("pre %s event_type = %q, want command.exec", tool, pre.EventType)
			}
			if pre.Command != "cat .env" {
				t.Errorf("command = %q, want cat .env", pre.Command)
			}
			if err := pre.Validate(); err != nil {
				t.Errorf("pre %s failed Validate: %v", tool, err)
			}

			post := Map(LifecycleOpenCodePostTool, AgentOpenCode, model.AgentOpenCode, "e",
				oc(tool, map[string]any{"command": "false"}, ocMeta(map[string]any{"exitCode": float64(1)})))
			if post.EventType != model.EventCommandResult {
				t.Fatalf("post %s event_type = %q, want command.result", tool, post.EventType)
			}
			if post.ExitCode == nil || *post.ExitCode != 1 {
				t.Errorf("post %s exit_code = %v, want 1 from structured metadata", tool, post.ExitCode)
			}
		})
	}
}

// A V2 tool id that merely CONTAINS "shell" is not the shell tool: the
// vocabulary stays exact and narrow (no aliases), matching the documented
// no-generic-aliases approach shared with the at-rest extractor.
func TestMapOpenCodeV2ShellFamilyStaysExact(t *testing.T) {
	for _, tool := range []string{"Shell", "bash_tool", "shellify", "webshell"} {
		if got := openCodeToolFamily(tool); got != "" {
			t.Errorf("openCodeToolFamily(%q) = %q, want \"\" (unknown stays generic)", tool, got)
		}
	}
}

// OpenCode 2.x rejects a default export that is not a Plugin definition
// ({ id, setup }): the loader fails with "Plugin must export a default
// definition with an id and an effect or setup function". The generated plugin
// must therefore default-export a definition object, register its hooks inside
// setup, and dispose those registrations from the returned cleanup. The V2
// contract is from @opencode/plugin (promise/plugin.d.ts): hooks are registered
// through ctx.tool.hook / ctx.session.hook and the event stream is consumed with
// ctx.event.subscribe.
// https://github.com/perplexityai/numbat/issues/109
func TestOpenCodePluginUsesV2DefinitionShape(t *testing.T) {
	src := openCodePluginSourceWithArgs("/usr/local/bin/numbat", nil)

	for _, want := range []string{
		// Definition object, not a V1 hook-returning function.
		`id: "numbat"`,
		"async setup(ctx)",
		// Hooks registered through the V2 domains.
		`ctx.tool.hook("execute.before"`,
		`ctx.tool.hook("execute.after"`,
		`ctx.session.hook("prompt"`,
		"ctx.event.subscribe(",
		// The working directory now comes from the context, not a function argument.
		"ctx.location.directory",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("generated plugin missing V2 definition shape %q", want)
		}
	}

	if strings.Contains(src, "export const NumbatPlugin = async ({ directory })") {
		t.Error("generated plugin still default-exports the V1 function shape, which OpenCode 2.x refuses to load")
	}
	if !strings.Contains(src, "export default") {
		t.Error("generated plugin has no default export")
	}

	// Every registered hook must be disposed on cleanup, or a config reload
	// stacks a second set of forwarding hooks.
	registrations := strings.Count(src, "REGISTRATIONS.push(")
	disposed := strings.Count(src, "registration.dispose()")
	if registrations == 0 {
		t.Error("generated plugin registers no hooks through setup")
	}
	if disposed == 0 {
		t.Error("generated plugin cleanup never disposes hook registrations")
	}
}

// The wire format the numbat runtime reads must not change with the host API:
// the V2 plugin reads `input` and `result.metadata` where V1 read
// `output.args` and `output.metadata`, but forwards them under the SAME keys
// the resolver already consumes. This keeps TestMapOpenCodeLiveShapeParity and
// the installer/runtime contract intact.
func TestOpenCodeV2PluginForwardsStableWireKeys(t *testing.T) {
	src := openCodePluginSourceWithArgs("/usr/local/bin/numbat", nil)

	for _, want := range []string{
		"tool: input?.tool",          // tool_name resolution accepts "tool"
		"callID: input?.id",          // V2 names the call id `id`; the runtime reads callID
		"args: input?.input",         // V2 moved the tool input from output.args to input
		"metadata: result?.metadata", // V2 after-hook carries result.metadata
	} {
		if !strings.Contains(src, want) {
			t.Errorf("V2 plugin missing stable wire forward %q", want)
		}
	}
}
