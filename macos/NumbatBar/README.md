# NumbatBar

A macOS menu bar app for numbat. It shows what your AI coding agents did that deserves a second look, without opening a terminal.

- The menu bar icon is a plain checkmark shield when nothing needs attention. It turns into a tinted shield with a count when unreviewed findings of medium severity or higher exist.
- The popover lists findings grouped by rule and can be filtered by severity or agent. Selecting one shows why the rule fired, the command involved, and the surrounding session reconstructed with `numbat timeline`. The pop-out button moves a finding into its own window, which stays open while you investigate.
- Each finding has a **What to check** section. It gives the question that decides whether the finding matters and what to do if the answer is no, rated as review, rotate if unexpected, or act now if unexpected. Where useful there's a command to copy, filled in with the session's project. For rules that touch secrets, it also points out that whatever the agent read reached the model provider and the session log on disk.
- **Mark Reviewed** clears a single finding. **Mute rule** hides every finding from a rule you accept, such as your own permission-mode choices. Muted rules can be restored from the ⋯ menu.
- Notifications fire for new findings at or above a chosen severity, and clicking one opens that finding. The first scan of each source is a silent baseline, so existing history never causes an alert burst.
- **Live monitoring** shows which agents have numbat hooks. Turning a hook on or off asks for confirmation first, because it edits that agent's configuration.

## Running it

```sh
macos/NumbatBar/scripts/bundle.sh --install   # builds, installs to /Applications, launches
```

The bundle includes a numbat CLI built from this checkout. To use an installed numbat instead, set `NUMBATBAR_SKIP_CLI=1` when bundling, or choose a binary in Settings. Without `--install` the app is left in `macos/NumbatBar/build/`. The version, build number (commit count) and commit appear in Settings and the ⋯ menu. Requires macOS 14 or later.

## omp

[omp](https://github.com/can1357/oh-my-pi) is a Pi fork that keeps its data in `~/.omp/agent`. numbat's Pi support reads that directory when `PI_CODING_AGENT_DIR` points at it. NumbatBar detects omp and does the following:

- Scans omp sessions next to the default agent locations and labels the results `omp`.
- Rescans only session files that changed since the last scan. The per-file cache lives in `~/Library/Application Support/NumbatBar/`. omp histories run to gigabytes: a full scan takes minutes, while an incremental one takes about a second.
- Lists omp as its own row under Live monitoring. Turning it on installs numbat's Pi extension into `~/.omp/agent/extensions/`. Its records go to `~/.numbat/omp-records.ndjson`, which keeps them separate from real Pi activity.
- **Resume in omp** opens the flagged session (`omp --resume <session>`) in its project directory. It uses Ghostty when installed, otherwise Terminal; change this in Settings › omp.
- If the omp scan fails, the other agents' findings and the last good omp results stay visible, and a warning says what went wrong.

numbat reports "unhandled entry type" and "unhandled message role" diagnostics on omp sessions. These do not hide agent actions. omp adds `custom` and `custom_message` entries (advisor notes, todo state, memory recalls, image attachments) and `developer` and `custom` message roles. The only entry type that records tool activity, `custom/tool_execution_start`, duplicates tool calls already present in omp's assistant messages, which numbat's Pi parser does read. Checked against 40 recent sessions: 1,259 tool starts, none missing from the 1,337 parsed tool calls.

## Live records

Hooks installed from the app write finding records to `~/.numbat/records.ndjson`, or to `omp-records.ndjson` for omp. The app tails both files every few seconds, so live findings appear and notify without waiting for the next scan.

Hooks record the absolute path of the numbat binary that installed them, and they fail open. If that path pointed inside NumbatBar.app, moving or deleting the app would quietly switch monitoring off. The app therefore installs hooks from a copy at `~/.numbat/bin/numbat` and refreshes that copy from its bundled CLI at every launch.

## Development

```sh
cd macos/NumbatBar
swift test                                  # NumbatBarCore tests
swift run NumbatBarSnapshots build/snapshots # every UI state, light and dark, as PNG
```

| Target | Contents |
|---|---|
| `NumbatBarCore` | Records, CLI client, scan cache, live record tailing, the store |
| `NumbatBarUI` | SwiftUI views |
| `NumbatBar` | App entry point |
| `NumbatBarSnapshots` | Renders the views from fixtures, for visual review without the menu bar |

`Sources/NumbatBarCore/Resources/rule-catalog.json` is generated from the rule YAML. Regenerate it after changing rules. `go test ./...` fails while it is stale.

```sh
go run ./macos/NumbatBar/tools/rulecatalog > macos/NumbatBar/Sources/NumbatBarCore/Resources/rule-catalog.json
```

## Screenshots

Rendered by `NumbatBarSnapshots` from fixture data.

| Findings | Detail with session context |
|---|---|
| <img src="docs/03-findings-dark.png" width="320"> | <img src="docs/06-detail-omp-timeline-dark.png" width="320"> |
| **Grouped findings** | **Hook install confirmation** |
| <img src="docs/04-group-expanded-light.png" width="320"> | <img src="docs/10-coverage-confirm-install-light.png" width="320"> |
