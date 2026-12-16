//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/perplexityai/numbat/internal/hook"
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
	stderr  interface{ String() string }
	exit    chan int
	cancel  context.CancelFunc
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
	return startListenWith(t, sock, args, records, &syncBuffer{})
}

type listenStderr interface {
	io.Writer
	String() string
}

func startListenWith(t *testing.T, sock string, args []string, records string, stderr listenStderr) *listenServer {
	t.Helper()
	s := &listenServer{t: t, sock: sock, records: records, args: args, stderr: stderr, exit: make(chan int, 1)}
	go func() {
		s.exit <- run(append(append([]string(nil), args...), "--stream", "--listen", sock), strings.NewReader(""), &bytes.Buffer{}, stderr)
	}()
	s.awaitListening()
	return s
}

func startListenOptions(t *testing.T, opts hookOptions, l hookListener, stderr listenStderr) *listenServer {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	l.stderr = stderr
	s := &listenServer{t: t, sock: l.path, stderr: stderr, exit: make(chan int, 1), cancel: cancel}
	go func() {
		s.exit <- opts.serveListen(ctx, l)
	}()
	s.awaitListening()
	return s
}

func listenOptions(t *testing.T, enforce bool) hookOptions {
	t.Helper()
	args, records := listenArgs(t)
	lc, err := hook.ResolveLifecycle("pi", "tool_call")
	if err != nil {
		t.Fatal(err)
	}
	sel, err := parseEmit([]string{"findings"})
	if err != nil {
		t.Fatal(err)
	}
	opts := hookOptions{
		event: "tool_call", lifecycle: lc, agent: "pi", sourceAgent: "pi", sel: sel, enforce: enforce,
		ruleDirs: multiFlag{args[slices.Index(args, "--rules-dir")+1]}, noBuiltin: true,
		stateDB: args[slices.Index(args, "--state-db")+1], engines: &hookEngineCache{},
	}
	if enforce {
		opts.modes, opts.file = []string{"file"}, records
	}
	return opts
}

func (s *listenServer) awaitListening() {
	t := s.t
	t.Helper()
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
}

// stop delivers SIGTERM, which the server has registered, and waits for exit.
func (s *listenServer) stop() int {
	if s.exit == nil {
		return 0
	}
	if s.cancel != nil {
		s.cancel()
	} else if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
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

func TestHookListenRefusesPathLockedByLiveServer(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	if err := os.Rename(s.sock, s.sock+".moved"); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	errb := &syncBuffer{}
	exit := make(chan int, 1)
	go func() {
		exit <- run(append(s.args, "--stream", "--listen", s.sock), strings.NewReader(""), &bytes.Buffer{}, errb)
	}()
	select {
	case code := <-exit:
		if code != 1 {
			t.Errorf("exit = %d, want 1; stderr=%q", code, errb.String())
		}
	case <-time.After(listenWait):
		t.Fatalf("second server replaced the socket of a live server; stderr=%q", errb.String())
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
	stderr := &findingPanicWriter{}
	s := startListenWith(t, listenSocketPath(t), []string{
		"hook", "tool_call", "--agent", "pi", "--rules-dir", rules, "--no-builtin-rules",
		"--state-db", filepath.Join(dir, "state.db"), "--emit", "findings",
	}, "", stderr)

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
	ln, _, err := listenHookSocket(sock, hookListenProbe)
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

func expectClosed(t *testing.T, conn net.Conn, within time.Duration) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(within)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection still open after %s: n=%d err=%v", within, n, err)
	}
}

func TestHookListenEvictsLongestIdlePeerAtCapacity(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	held := make([]net.Conn, 16)
	readers := make([]*bufio.Reader, len(held))
	for i := range held {
		held[i] = s.dial()
		readers[i] = bufio.NewReader(held[i])
		if got := exchange(t, held[i], readers[i], listenAllowPayload); got != "{}\n" {
			t.Fatalf("response %d = %q", i, got)
		}
	}
	conn := s.dial()
	if got := exchange(t, conn, bufio.NewReader(conn), listenDenyPayload); !strings.HasPrefix(got, `{"block":true,`) {
		t.Fatalf("response with every slot idle = %q", got)
	}
	expectClosed(t, held[0], listenPrompt)
	for i := 1; i < len(held); i++ {
		if got := exchange(t, held[i], readers[i], listenAllowPayload); got != "{}\n" {
			t.Fatalf("held connection %d after eviction = %q", i, got)
		}
	}
}

func TestHookListenReplacesHalfOpenPeersAtCapacity(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	held := make([]net.Conn, 16)
	for i := range held {
		held[i] = s.dial()
		if _, err := held[i].Write([]byte(`{"session_id":`)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	conn := s.dial()
	if got := exchange(t, conn, bufio.NewReader(conn), listenDenyPayload); !strings.HasPrefix(got, `{"block":true,`) {
		t.Fatalf("response with every slot mid-frame = %q", got)
	}
	expectClosed(t, held[0], listenPrompt)
}

func TestListenConnsRefusesWhenEveryPeerHasAFrame(t *testing.T) {
	active := &listenConns{conns: map[net.Conn]time.Time{}}
	pipe := func() net.Conn {
		server, client := net.Pipe()
		t.Cleanup(func() {
			if err := errors.Join(server.Close(), client.Close()); err != nil {
				t.Error(err)
			}
		})
		return server
	}
	busy := make([]net.Conn, 2)
	for i := range busy {
		busy[i] = pipe()
		if evicted, ok := active.admit(busy[i], len(busy)); !ok || evicted != nil {
			t.Fatalf("admit %d = %v, %v", i, evicted, ok)
		}
		if !active.waiting(busy[i], false) {
			t.Fatalf("connection %d lost its slot", i)
		}
	}
	if evicted, ok := active.admit(pipe(), len(busy)); ok || evicted != nil {
		t.Fatalf("admit with every peer holding a frame = %v, %v; want refused", evicted, ok)
	}
	if !active.waiting(busy[1], true) {
		t.Fatal("idle connection lost its slot")
	}
	evicted, ok := active.admit(pipe(), len(busy))
	if !ok || evicted != busy[1] {
		t.Fatalf("admit with one idle peer evicted %v, ok=%v; want the idle peer", evicted, ok)
	}
	if active.waiting(busy[1], false) {
		t.Error("evicted connection kept its slot")
	}
}

func TestHookListenShutdownLeavesReplacedSocket(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	if err := os.Rename(s.sock, s.sock+".moved"); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", s.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if code := s.stop(); code != 0 {
		t.Errorf("exit = %d, want 0; stderr=%q", code, s.stderr.String())
	}
	if _, err := os.Lstat(s.sock); err != nil {
		t.Errorf("shutdown removed a socket it did not bind: %v", err)
	}
	if want := "is no longer this listener's socket; leaving it"; !strings.Contains(s.stderr.String(), want) {
		t.Errorf("stderr = %q, want %q", s.stderr.String(), want)
	}
}

func TestHookListenClosesIdleAndStalledPeers(t *testing.T) {
	s := startListenOptions(t, listenOptions(t, true), hookListener{
		path: listenSocketPath(t), idle: 200 * time.Millisecond, frame: 200 * time.Millisecond,
	}, &syncBuffer{})
	idle := s.dial()
	r := bufio.NewReader(idle)
	if got := exchange(t, idle, r, listenAllowPayload); got != "{}\n" {
		t.Fatalf("response = %q", got)
	}
	expectClosed(t, idle, listenPrompt)
	stalled := s.dial()
	if _, err := stalled.Write([]byte(`{"session_id":`)); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, stalled, listenPrompt)
	conn := s.dial()
	if got := exchange(t, conn, bufio.NewReader(conn), listenDenyPayload); !strings.HasPrefix(got, `{"block":true,`) {
		t.Errorf("response after closing stalled peers = %q", got)
	}
}

func TestHookListenIdlePeersDoNotReserveFrameBuffers(t *testing.T) {
	s := startListen(t, listenSocketPath(t))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range hookListenMaxConns {
		s.dial()
	}
	time.Sleep(200 * time.Millisecond)
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > maxHookStdin {
		t.Errorf("%d idle peers allocated %d bytes, want at most %d", hookListenMaxConns, grew, maxHookStdin)
	}
}

func TestHookStreamStopsQueuedPayloadsAtShutdown(t *testing.T) {
	setTestHome(t, t.TempDir())
	lc, err := hook.ResolveLifecycle("pi", "tool_call")
	if err != nil {
		t.Fatal(err)
	}
	opts := hookOptions{event: "tool_call", lifecycle: lc, agent: "pi", sourceAgent: "pi", noBuiltin: true}
	server, client := net.Pipe()
	defer client.Close()
	var evaluate sync.Mutex
	done := make(chan struct{})
	evaluate.Lock()
	exit := make(chan int, 1)
	go func() {
		defer server.Close()
		exit <- opts.serveStream(streamIO{r: server, w: server, stderr: io.Discard, peer: &streamPeer{evaluate: &evaluate, done: done, conn: server}})
	}()
	go func() { _, _ = client.Write([]byte(listenDenyPayload + "\n" + listenAllowPayload + "\n")) }()
	time.Sleep(100 * time.Millisecond)
	close(done)
	evaluate.Unlock()
	select {
	case code := <-exit:
		if code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	case <-time.After(listenWait):
		t.Fatal("serveStream did not stop")
	}
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("responses after shutdown = %q, want none", got)
	}
}

type stallingWriter struct {
	syncBuffer
	release chan struct{}
}

func (w *stallingWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"record_type"`)) {
		<-w.release
	}
	return w.syncBuffer.Write(p)
}

func TestHookListenShutdownBoundedByStalledStderr(t *testing.T) {
	const grace = time.Second
	stderr := &stallingWriter{release: make(chan struct{})}
	defer close(stderr.release)
	s := startListenOptions(t, listenOptions(t, false), hookListener{
		path: listenSocketPath(t), grace: grace, logWait: 100 * time.Millisecond,
	}, stderr)
	conn := s.dial()
	if _, err := conn.Write([]byte(listenDenyPayload + "\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	if code := s.stop(); code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	if elapsed := time.Since(start); elapsed > grace+listenPrompt {
		t.Errorf("shutdown took %s with stderr stalled, want about %s", elapsed, grace)
	}
}

type diagnosticStallWriter struct {
	syncBuffer
	release chan struct{}
}

func (w *diagnosticStallWriter) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("hook: read stream")) {
		<-w.release
	}
	return w.syncBuffer.Write(p)
}

func TestHookListenStalledStderrDoesNotHoldSlots(t *testing.T) {
	stderr := &diagnosticStallWriter{release: make(chan struct{})}
	defer close(stderr.release)
	s := startListenOptions(t, listenOptions(t, true), hookListener{
		path: listenSocketPath(t), frame: 100 * time.Millisecond,
	}, stderr)
	for range 5 {
		held := make([]net.Conn, 16)
		for i := range held {
			held[i] = s.dial()
			if _, err := held[i].Write([]byte(`{"session_id":`)); err != nil {
				t.Fatal(err)
			}
		}
		for conn := range slices.Values(held) {
			expectClosed(t, conn, listenPrompt)
		}
	}
	conn := s.dial()
	if got := exchange(t, conn, bufio.NewReader(conn), listenDenyPayload); !strings.HasPrefix(got, `{"block":true,`) {
		t.Errorf("response after stalled diagnostics = %q", got)
	}
}
