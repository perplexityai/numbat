//go:build unix

package main

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	listenDenyPayload  = `{"session_id":"s1","cwd":"/proj","tool_call_id":"t1","tool_name":"bash","tool_input":{"command":"cat .env"}}`
	listenAllowPayload = `{"session_id":"s1","cwd":"/proj","tool_call_id":"t2","tool_name":"bash","tool_input":{"command":"ls"}}`
	listenWait         = 10 * time.Second
	listenPrompt       = 2 * time.Second
)

type listenServer struct {
	t       *testing.T
	sock    string
	records string
	args    []string
	stderr  *syncBuffer
	exit    chan int
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// listenArgs returns pi enforce-mode hook arguments sharing one rules
// directory, so a single invocation and a socket exchange are comparable.
func listenArgs(t *testing.T) (args []string, records string) {
	t.Helper()
	setTestHome(t, t.TempDir())
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	if err := os.Mkdir(rules, streamDirMode); err != nil {
		t.Fatal(err)
	}
	rule := filepath.Join(rules, streamRuleFile)
	if err := os.WriteFile(rule, []byte(criticalEnforceRule), streamFileMode); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-streamRuleAge)
	for _, path := range []string{rule, rules} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	records = filepath.Join(dir, "records.ndjson")
	return []string{
		"hook", "tool_call", "--agent", "pi", "--enforce",
		"--rules-dir", rules, "--no-builtin-rules", "--state-db", filepath.Join(dir, "state.db"),
		"--emit", "findings", "--output", "file", "--output-file", records,
	}, records
}

// listenSocketPath stays short: Unix socket paths are limited to about 104
// bytes on some platforms, which a nested t.TempDir can exceed.
func listenSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "nbl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "hook.sock")
}

func startListen(t *testing.T, sock string) *listenServer {
	t.Helper()
	args, records := listenArgs(t)
	s := &listenServer{t: t, sock: sock, records: records, args: args, stderr: &syncBuffer{}, exit: make(chan int, 1)}
	go func() {
		s.exit <- run(append(append([]string(nil), args...), "--stream", "--listen", sock), strings.NewReader(""), &bytes.Buffer{}, s.stderr)
	}()
	deadline := time.Now().Add(listenWait)
	for !strings.Contains(s.stderr.String(), "hook: listening on ") {
		select {
		case code := <-s.exit:
			t.Fatalf("server exited %d before listening; stderr=%q", code, s.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not listen; stderr=%q", s.stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() { s.stop() })
	return s
}

// stop delivers SIGTERM, which the server has registered, and waits for exit.
func (s *listenServer) stop() int {
	if s.exit == nil {
		return 0
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		s.t.Fatal(err)
	}
	select {
	case code := <-s.exit:
		s.exit = nil
		return code
	case <-time.After(listenWait + hookListenGrace):
		s.t.Fatal("server did not stop after SIGTERM")
		return 0
	}
}

func (s *listenServer) dial() net.Conn {
	s.t.Helper()
	conn, err := net.Dial("unix", s.sock)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func exchange(t *testing.T, conn net.Conn, r *bufio.Reader, payload string) string {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(listenWait)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(payload + "\n")); err != nil {
		t.Fatal(err)
	}
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return line
}

// singleResponse is the response a one-shot invocation writes for payload.
func singleResponse(t *testing.T, args []string, payload string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, strings.NewReader(payload), &out, &errb); code != 0 {
		t.Fatalf("single invocation exit=%d stderr=%q", code, errb.String())
	}
	return out.String()
}

func TestHookListenAllowAndDeny(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	info, err := os.Lstat(s.sock)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != hookSocketPerm {
		t.Errorf("socket mode = %o, want %o", got, hookSocketPerm)
	}
	conn := s.dial()
	r := bufio.NewReader(conn)
	deny := exchange(t, conn, r, listenDenyPayload)
	allow := exchange(t, conn, r, listenAllowPayload)
	if !strings.HasPrefix(deny, `{"block":true,`) {
		t.Errorf("deny response = %q", deny)
	}
	if allow != "{}\n" {
		t.Errorf("allow response = %q, want {}", allow)
	}
	single, _ := listenArgs(t)
	if want := singleResponse(t, single, listenDenyPayload); deny != want {
		t.Errorf("socket deny = %q, single invocation = %q", deny, want)
	}
	if want := singleResponse(t, single, listenAllowPayload); allow != want {
		t.Errorf("socket allow = %q, single invocation = %q", allow, want)
	}
	if code := s.stop(); code != 0 {
		t.Fatalf("exit = %d; stderr=%q", code, s.stderr.String())
	}
	var findings int
	for _, record := range readHookRecords(t, s.records) {
		if record["record_type"] == "finding" && record["rule_id"] == "enforce_test.critical_block" {
			findings++
		}
	}
	if findings != 1 {
		t.Errorf("findings = %d, want 1", findings)
	}
}

func TestHookListenIdleConnectionDoesNotBlockOthers(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	idle := s.dial()
	if _, err := idle.Write([]byte(`{"session_id":`)); err != nil {
		t.Fatal(err)
	}
	conn := s.dial()
	start := time.Now()
	got := exchange(t, conn, bufio.NewReader(conn), listenDenyPayload)
	if !strings.HasPrefix(got, `{"block":true,`) {
		t.Errorf("response = %q", got)
	}
	if elapsed := time.Since(start); elapsed > listenPrompt {
		t.Errorf("response took %s with an idle peer connected", elapsed)
	}
}

func TestHookListenClientDisconnectKeepsServing(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	first := s.dial()
	if _, err := first.Write([]byte(listenDenyPayload + "\n" + `{"partial":`)); err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	second := s.dial()
	r := bufio.NewReader(second)
	if got := exchange(t, second, r, listenAllowPayload); got != "{}\n" {
		t.Errorf("response after peer disconnect = %q", got)
	}
	if got := exchange(t, second, r, listenDenyPayload); !strings.HasPrefix(got, `{"block":true,`) {
		t.Errorf("second response = %q", got)
	}
}

func TestHookListenReplacesStaleSocket(t *testing.T) {
	sock := listenSocketPath(t)
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("stale socket missing: %v", err)
	}
	s := startListen(t, sock)
	conn := s.dial()
	if got := exchange(t, conn, bufio.NewReader(conn), listenAllowPayload); got != "{}\n" {
		t.Errorf("response = %q", got)
	}
}

func TestHookListenRefusesNonSocketAndLiveSocket(t *testing.T) {
	args, _ := listenArgs(t)
	sock := listenSocketPath(t)
	if err := os.WriteFile(sock, []byte("keep"), streamFileMode); err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	if code := run(append(args, "--stream", "--listen", sock), strings.NewReader(""), &bytes.Buffer{}, &errb); code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
	if want := "exists and is not a socket"; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr = %q, want %q", errb.String(), want)
	}
	if data, err := os.ReadFile(sock); err != nil || string(data) != "keep" {
		t.Errorf("non-socket file changed: %q, %v", data, err)
	}

	live := listenSocketPath(t)
	ln, err := net.Listen("unix", live)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errb.Reset()
	if code := run(append(args, "--stream", "--listen", live), strings.NewReader(""), &bytes.Buffer{}, &errb); code != 1 {
		t.Errorf("live socket exit = %d, want 1", code)
	}
	if want := "is already being served"; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr = %q, want %q", errb.String(), want)
	}
}

func TestHookListenRequiresStream(t *testing.T) {
	args, _ := listenArgs(t)
	for name, extra := range map[string][]string{
		"without stream": {"--listen", listenSocketPath(t)},
		"empty path":     {"--stream", "--listen", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(append(append([]string(nil), args...), extra...), strings.NewReader(listenDenyPayload), &out, &errb); code != 1 {
				t.Errorf("exit = %d, want 1", code)
			}
			if out.Len() != 0 {
				t.Errorf("stdout = %q, want no response", out.String())
			}
			if !strings.HasPrefix(errb.String(), "hook: --listen requires ") {
				t.Errorf("stderr = %q", errb.String())
			}
		})
	}
}

func TestHookListenSignalRemovesSocket(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	conn := s.dial()
	r := bufio.NewReader(conn)
	if got := exchange(t, conn, r, listenAllowPayload); got != "{}\n" {
		t.Errorf("response = %q", got)
	}
	if code := s.stop(); code != 0 {
		t.Errorf("exit = %d, want 0; stderr=%q", code, s.stderr.String())
	}
	if _, err := os.Lstat(s.sock); !os.IsNotExist(err) {
		t.Errorf("socket still present after SIGTERM: %v", err)
	}
	if strings.Contains(s.stderr.String(), "hook: accept:") {
		t.Errorf("shutdown logged an accept error; stderr=%q", s.stderr.String())
	}
	if _, err := r.ReadString('\n'); err == nil {
		t.Error("connection still open after shutdown")
	}
}

func TestHookStreamRejectsInvalidFlagsWithExitOne(t *testing.T) {
	args, _ := listenArgs(t)
	for name, extra := range map[string][]string{
		"negative rotation size with listen": {"--output-file-max-bytes", "-1", "--stream", "--listen", listenSocketPath(t)},
		"negative rotation size":             {"--output-file-max-bytes", "-1", "--stream"},
		"negative record size with listen":   {"--max-record-bytes", "-1", "--stream", "--listen", listenSocketPath(t)},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(append(append([]string(nil), args...), extra...), strings.NewReader(listenDenyPayload), &out, &errb); code != 1 {
				t.Errorf("exit = %d, want 1; stderr=%q", code, errb.String())
			}
			if out.Len() != 0 {
				t.Errorf("stdout = %q, want no response", out.String())
			}
			if !strings.Contains(errb.String(), "must be non-negative") {
				t.Errorf("stderr = %q", errb.String())
			}
		})
	}
}

type findingPanicWriter struct {
	syncBuffer
	panicked bool
}

func (w *findingPanicWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	first := !w.panicked && bytes.Contains(p, []byte(`"record_type":"finding"`))
	w.panicked = w.panicked || first
	w.mu.Unlock()
	if first {
		panic("injected panic from finding write")
	}
	return w.syncBuffer.Write(p)
}

func TestHookListenPanicReleasesStateDB(t *testing.T) {
	setTestHome(t, t.TempDir())
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	if err := os.Mkdir(rules, streamDirMode); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{streamRuleFile: criticalEnforceRule, streamSecondRule: enforceEventCountChainRule} {
		if err := os.WriteFile(filepath.Join(rules, name), []byte(body), streamFileMode); err != nil {
			t.Fatal(err)
		}
	}
	sock := listenSocketPath(t)
	stderr := &findingPanicWriter{}
	exit := make(chan int, 1)
	go func() {
		exit <- run([]string{
			"hook", "tool_call", "--agent", "pi", "--rules-dir", rules, "--no-builtin-rules",
			"--state-db", filepath.Join(dir, "state.db"), "--emit", "findings", "--stream", "--listen", sock,
		}, strings.NewReader(""), &bytes.Buffer{}, stderr)
	}()
	deadline := time.Now().Add(listenWait)
	for !strings.Contains(stderr.String(), "hook: listening on ") {
		if time.Now().After(deadline) {
			t.Fatalf("server did not listen; stderr=%q", stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	s := &listenServer{t: t, sock: sock, exit: exit}
	t.Cleanup(func() { s.stop() })

	first := s.dial()
	if _, err := first.Write([]byte(listenDenyPayload + "\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(first).ReadString('\n'); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !strings.Contains(stderr.String(), "hook: recovered from panic") {
		t.Fatalf("panic not injected; stderr=%q", stderr.String())
	}
	second := s.dial()
	exchange(t, second, bufio.NewReader(second), listenDenyPayload)
	if got := stderr.String(); strings.Contains(got, "state database unavailable") || !strings.Contains(got, `"record_type":"finding"`) {
		t.Errorf("state database not released after a recovered panic; stderr=%q", got)
	}
}

func TestHookListenBindsOwnerOnlyUnderPermissiveUmask(t *testing.T) {
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
	sock := listenSocketPath(t)
	if err := os.Chmod(filepath.Dir(sock), 0o777); err != nil {
		t.Fatal(err)
	}
	ln, err := listenHookSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	info, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != hookSocketPerm {
		t.Errorf("socket mode = %o, want %o", got, hookSocketPerm)
	}
	if got := syscall.Umask(0); got != 0 {
		t.Errorf("umask after bind = %o, want the caller's 0", got)
	}
}

func TestHookListenKeepsSocketItCannotProbe(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses socket file permissions")
	}
	args, _ := listenArgs(t)
	sock := listenSocketPath(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatal(err)
	}
	errb := &syncBuffer{}
	exit := make(chan int, 1)
	go func() {
		exit <- run(append(args, "--stream", "--listen", sock), strings.NewReader(""), &bytes.Buffer{}, errb)
	}()
	select {
	case code := <-exit:
		if code != 1 {
			t.Errorf("exit = %d, want 1", code)
		}
	case <-time.After(listenWait):
		s := &listenServer{t: t, exit: exit}
		s.stop()
		t.Fatalf("server replaced a socket it could not probe; stderr=%q", errb.String())
	}
	if want := "refusing to remove it"; !strings.Contains(errb.String(), want) {
		t.Errorf("stderr = %q, want %q", errb.String(), want)
	}
	if info, err := os.Lstat(sock); err != nil || info.Mode().Perm() != 0 {
		t.Errorf("live socket replaced: %v", err)
	}
}
