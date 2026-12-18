//go:build windows

package hook

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestWindowsHookCommandRunsInEveryWindowsShell runs a command built the same
// way as a hook command through the shells agents use on Windows. Codex runs
// hook commands through its session shell, which is PowerShell; other agents
// use cmd.exe or Git Bash. The encoded script only exits with a known code, so
// the test shows that each shell reached PowerShell and ran the script.
// powershell.exe -Command reports only success or failure as its exit code, so
// the PowerShell case passes the hook's exit code on explicitly. A quoted
// executable at the head of the command is a parse error there instead.
func TestWindowsHookCommandRunsInEveryWindowsShell(t *testing.T) {
	const wantCode = 7
	cmd := windowsCommandHead(systemPowerShellPath()) +
		" -NoLogo -NoProfile -NonInteractive -EncodedCommand " + encodePowerShell("exit 7")

	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatalf("GetSystemDirectory: %v", err)
	}
	shells := map[string]*exec.Cmd{
		"PowerShell": exec.Command(filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe"),
			"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", cmd+"; exit $LASTEXITCODE"),
		"cmd.exe": exec.Command(filepath.Join(systemDir, "cmd.exe"), "/d", "/c", cmd),
	}
	if bash, err := exec.LookPath("bash.exe"); err == nil && strings.Contains(strings.ToLower(bash), `\git\`) {
		shells["Git Bash"] = exec.Command(bash, "-c", cmd)
	}
	for name, c := range shells {
		t.Run(name, func(t *testing.T) {
			out, err := c.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != wantCode {
				t.Fatalf("%s did not run the hook command (want exit %d): err=%v output=%s\ncommand: %s",
					name, wantCode, err, out, cmd)
			}
		})
	}
}
