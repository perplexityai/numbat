//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// hookSocketPerm restricts --listen connections to the owning user. Deny
// decisions flow over the socket, so other local users must not be able to
// connect; a shared caller belongs in the same user or behind a directory the
// operator controls.
const hookSocketPerm = 0o600

// hookListenGrace bounds how long shutdown takes after SIGINT or SIGTERM,
// including the final diagnostic. It covers the five-second hook HTTP timeout
// with margin while staying inside common container termination grace periods.
var hookListenGrace = 8 * time.Second

// hookListenLogWait is the part of hookListenGrace reserved for the shutdown
// diagnostic, so a stalled stderr cannot hold the process past the grace.
var hookListenLogWait = 250 * time.Millisecond

// hookListenProbe bounds the liveness probe of an existing socket at PATH.
const hookListenProbe = 200 * time.Millisecond

// hookListenMaxConns caps concurrently served connections. Evaluation is
// serialized, so more peers only add queued memory; a connection over the cap
// is closed at accept.
const hookListenMaxConns = 16

// The --listen connection deadlines: a peer may stay idle between payloads
// for hookListenIdle, must deliver a started payload line within
// hookListenFrame, and must accept its response within hookListenWrite.
var (
	hookListenIdle  = 10 * time.Minute
	hookListenFrame = 10 * time.Second
	hookListenWrite = 10 * time.Second
)

// listen serves the --stream protocol on every connection accepted at path
// until SIGINT or SIGTERM. Rule evaluation is serialized: the engine cache is
// unsynchronized and each exchange opens the shared bbolt state database, so
// concurrent exchanges would race the cache or contend for the state lock and
// skip sequence rules.
func (opts hookOptions) listen(path string, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return opts.serveListen(ctx, path, stderr)
}

func (opts hookOptions) serveListen(ctx context.Context, path string, stderr io.Writer) int {
	stderr = &lockedWriter{w: stderr}
	grace, logWait := hookListenGrace, hookListenLogWait
	idle, frame, write := hookListenIdle, hookListenFrame, hookListenWrite
	path, err := expandHookPath(path)
	if err != nil {
		fmt.Fprintf(stderr, "hook: --listen: %v\n", err)
		return 1
	}
	ln, err := listenHookSocket(path)
	if err != nil {
		fmt.Fprintf(stderr, "hook: --listen: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "hook: listening on %s\n", path)

	var (
		evaluate sync.Mutex
		mu       sync.Mutex
		conns    = map[net.Conn]struct{}{}
		wg       sync.WaitGroup
		slots    = make(chan struct{}, hookListenMaxConns)
	)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
			default:
				fmt.Fprintf(stderr, "hook: accept: %v\n", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			break
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		mu.Lock()
		conns[conn] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(conns, conn)
				mu.Unlock()
				_ = conn.Close()
				<-slots
			}()
			_ = opts.serveStream(conn, conn, stderr, &streamPeer{
				evaluate: &evaluate,
				done:     ctx.Done(),
				conn:     conn,
				idle:     idle,
				frame:    frame,
				write:    write,
			})
		}()
	}

	deadline := time.Now().Add(grace - logWait)
	mu.Lock()
	for conn := range conns {
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseRead()
		}
		_ = conn.SetReadDeadline(time.Now())
		_ = conn.SetWriteDeadline(deadline)
	}
	mu.Unlock()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Until(deadline)):
		mu.Lock()
		for conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		logged := make(chan struct{})
		go func() {
			fmt.Fprintf(stderr, "hook: closed connections still busy after %s\n", grace)
			close(logged)
		}()
		select {
		case <-logged:
		case <-time.After(logWait):
		}
	}
	return 0
}

// listenHookSocket binds a Unix socket at path. A socket left by a dead
// server is replaced; a live server or any other file type is refused. The
// process umask is tightened for the bind itself, so the socket is created
// with hookSocketPerm and is never reachable with a wider mode.
func listenHookSocket(path string) (*net.UnixListener, error) {
	if err := removeHookSocket(path); err != nil {
		return nil, err
	}
	old := syscall.Umask(0o777 &^ hookSocketPerm)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	return ln, nil
}

// removeHookSocket removes a stale socket at path. It refuses a non-socket
// and any socket whose probe fails other than with ECONNREFUSED, because a
// full accept queue, a permission error, or a timeout can come from a live
// server.
func removeHookSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket; refusing to remove it", path)
	}
	conn, err := net.DialTimeout("unix", path, hookListenProbe)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("%s is already being served", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("probe existing socket %s: %w; refusing to remove it", path, err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove stale socket %s: %w", path, err)
	}
	return nil
}

// lockedWriter keeps diagnostics from concurrent connections whole.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
