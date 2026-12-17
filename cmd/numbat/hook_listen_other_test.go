//go:build !unix

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestHookListenUnsupported(t *testing.T) {
	setTestHome(t, t.TempDir())
	var out, errb bytes.Buffer
	code := run([]string{"hook", "tool_call", "--agent", "pi", "--stream", "--listen", "hook.sock"}, strings.NewReader(""), &out, &errb)
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q, want no response", out.String())
	}
	if want := "hook: --listen is supported only on Unix\n"; errb.String() != want {
		t.Errorf("stderr = %q, want %q", errb.String(), want)
	}
}
