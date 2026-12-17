//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// hookSocketPerm restricts --listen connections to the owning user. Deny
// decisions flow over the socket, so other local users must not be able to
// connect; a shared caller belongs in the same user or behind a directory the
// operator controls.
const hookSocketPerm = 0o600

// hookListenGrace bounds how long shutdown waits for in-flight exchanges after
// SIGINT or SIGTERM. It covers the five-second hook HTTP timeout with margin
// while staying inside common container termination grace periods.
const hookListenGrace = 8 * time.Second

const hookListenLogWait = 250 * time.Millisecond

// hookListenProbe bounds the liveness probe of an existing socket at PATH.
const hookListenProbe = 200 * time.Millisecond

const hookListenMaxConns = 16

const hookListenLogQueue = 64

const hookListenEvictGap = time.Millisecond

const (
	hookListenIdle  = 10 * time.Minute
	hookListenFrame = 10 * time.Second
	hookListenWrite = 10 * time.Second
)

type hookListener struct {
	path     string
	stderr   io.Writer
	grace    time.Duration
	logWait  time.Duration
	probe    time.Duration
	idle     time.Duration
	frame    time.Duration
	write    time.Duration
	evictGap time.Duration
	maxConns int
}

func (l hookListener) withFallbacks() hookListener {
	if l.grace == 0 {
		l.grace = hookListenGrace
	}
	if l.logWait == 0 {
		l.logWait = hookListenLogWait
	}
	if l.probe == 0 {
		l.probe = hookListenProbe
	}
	if l.idle == 0 {
		l.idle = hookListenIdle
	}
	if l.frame == 0 {
		l.frame = hookListenFrame
	}
	if l.write == 0 {
		l.write = hookListenWrite
	}
	if l.evictGap == 0 {
		l.evictGap = hookListenEvictGap
	}
	if l.maxConns == 0 {
		l.maxConns = hookListenMaxConns
	}
	return l
}

// listen serves the --stream protocol on every connection accepted at path
// until SIGINT or SIGTERM. Rule evaluation is serialized: the engine cache is
// unsynchronized and each exchange opens the shared bbolt state database, so
// concurrent exchanges would race the cache or contend for the state lock and
// skip sequence rules.
func (opts hookOptions) listen(path string, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return opts.serveListen(ctx, hookListener{path: path, stderr: stderr})
}

func (opts hookOptions) serveListen(ctx context.Context, l hookListener) int {
	l = l.withFallbacks()
	stderr := io.Writer(&lockedWriter{w: l.stderr})
	l.stderr = stderr
	path, err := expandHookPath(l.path)
	if err != nil {
		fmt.Fprintf(stderr, "hook: --listen: %v\n", err)
		return 1
	}
	lock, err := lockHookSocket(path)
	if err != nil {
		fmt.Fprintf(stderr, "hook: --listen: %v\n", err)
		return 1
	}
	ln, bound, err := listenHookSocket(path, l.probe)
	if err != nil {
		fmt.Fprintf(stderr, "hook: --listen: %v\n", errors.Join(err, lock.Close()))
		return 1
	}
	fmt.Fprintf(stderr, "hook: listening on %s\n", path)
	records := stderr
	diag := &listenLog{entries: make(chan listenLogEntry, hookListenLogQueue)}
	stop := make(chan struct{})
	defer close(stop)
	go diag.run(records, stop)
	stderr = diag
	l.stderr = diag

	var (
		evaluate sync.Mutex
		active   = &listenConns{conns: map[net.Conn]time.Time{}}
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
		if !l.admit(ctx, conn, active) {
			continue
		}
		go func() {
			defer active.wg.Done()
			defer func() {
				active.remove(conn)
				_ = conn.Close()
			}()
			_ = opts.serveStream(streamIO{r: conn, w: conn, stderr: records, diag: diag, peer: &streamPeer{
				evaluate: &evaluate,
				done:     ctx.Done(),
				conn:     conn,
				idle:     l.idle,
				frame:    l.frame,
				write:    l.write,
				waiting:  func(idle bool) bool { return active.waiting(conn, idle) },
			}})
		}()
	}
	removeErr := errors.Join(removeOwnSocket(path, bound), lock.Close())
	if err := errors.Join(removeErr, active.drain(l.grace, l.logWait)); err != nil {
		diag.logBounded(fmt.Sprintf("hook: %v\n", err), l.logWait)
	}
	return 0
}

type listenConns struct {
	mu    sync.Mutex
	conns map[net.Conn]time.Time
	wg    sync.WaitGroup
}

func (c *listenConns) admit(conn net.Conn, limit int) (net.Conn, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var evicted net.Conn
	if len(c.conns) >= limit {
		evicted = c.idlest()
		if evicted == nil {
			return nil, false
		}
		delete(c.conns, evicted)
	}
	c.conns[conn] = time.Now()
	c.wg.Add(1)
	return evicted, true
}

func (c *listenConns) idlest() net.Conn {
	var (
		oldest net.Conn
		since  time.Time
	)
	for conn, idle := range c.conns {
		if !idle.IsZero() && (oldest == nil || idle.Before(since)) {
			oldest, since = conn, idle
		}
	}
	return oldest
}

func (c *listenConns) waiting(conn net.Conn, idle bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	since, ok := c.conns[conn]
	switch {
	case !ok:
		return false
	case !idle:
		c.conns[conn] = time.Time{}
	case since.IsZero():
		c.conns[conn] = time.Now()
	}
	return true
}

func (c *listenConns) remove(conn net.Conn) {
	c.mu.Lock()
	delete(c.conns, conn)
	c.mu.Unlock()
}

func (c *listenConns) drain(grace, logWait time.Duration) error {
	now := time.Now()
	deadline := now.Add(grace - logWait)
	var err error
	c.mu.Lock()
	for conn := range c.conns {
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseRead()
		}
		err = errors.Join(err, conn.SetReadDeadline(now), conn.SetWriteDeadline(deadline))
	}
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return err
	case <-time.After(time.Until(deadline)):
	}
	c.mu.Lock()
	for conn := range c.conns {
		err = errors.Join(err, conn.Close())
	}
	c.mu.Unlock()
	return errors.Join(err, fmt.Errorf("closed connections still busy after %s", grace))
}

func (l hookListener) admit(ctx context.Context, conn net.Conn, active *listenConns) bool {
	stderr := l.stderr
	evicted, ok := active.admit(conn, l.maxConns)
	if !ok {
		evicted = conn
	}
	if evicted == nil {
		return true
	}
	if err := evicted.Close(); err != nil {
		fmt.Fprintf(stderr, "hook: close connection over the limit: %v\n", err)
	}
	if ok {
		select {
		case <-time.After(l.evictGap):
		case <-ctx.Done():
		}
	}
	return ok
}

type listenLog struct {
	entries chan listenLogEntry
}

type listenLogEntry struct {
	line    []byte
	written chan struct{}
}

func (q *listenLog) Write(p []byte) (int, error) {
	select {
	case q.entries <- listenLogEntry{line: bytes.Clone(p), written: make(chan struct{})}:
	default:
	}
	return len(p), nil
}

func (q *listenLog) run(w io.Writer, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case e := <-q.entries:
			fmt.Fprintf(w, "%s", e.line)
			close(e.written)
		}
	}
}

func (q *listenLog) logBounded(msg string, wait time.Duration) {
	timeout := time.After(wait)
	e := listenLogEntry{line: []byte(msg), written: make(chan struct{})}
	select {
	case q.entries <- e:
	case <-timeout:
		return
	}
	select {
	case <-e.written:
	case <-timeout:
	}
}

func lockHookSocket(path string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Clean(path+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, hookSocketPerm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s.lock exists and is not a regular file", path)
	}
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		err = fmt.Errorf("%s is already being served", path)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func listenHookSocket(path string, probe time.Duration) (*net.UnixListener, fs.FileInfo, error) {
	if err := removeHookSocket(path, probe); err != nil {
		return nil, nil, err
	}
	old := syscall.Umask(0o777 &^ hookSocketPerm)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, nil, err
	}
	ln.SetUnlinkOnClose(false)
	bound, err := os.Lstat(path)
	if err != nil {
		return nil, nil, errors.Join(err, ln.Close())
	}
	return ln, bound, nil
}

func removeOwnSocket(path string, bound fs.FileInfo) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(bound, info) {
		return fmt.Errorf("%s is no longer this listener's socket; leaving it", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func removeHookSocket(path string, probe time.Duration) error {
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
	conn, err := net.DialTimeout("unix", path, probe)
	if err == nil {
		return errors.Join(fmt.Errorf("%s is already being served", path), conn.Close())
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
