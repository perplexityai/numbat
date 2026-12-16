//go:build unix

package output

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// rotateReopenLimit bounds how often one write follows a path that other
// writers keep rotating underneath it.
const rotateReopenLimit = 16

// rotateTieWait bounds how long a rotation waits for the file clock to pass
// the segment's mtime. numbat ship orders segments by mtime and replays a
// segment whose mtime ties the one it just drained; one coarse clock tick is
// at most a few milliseconds on Linux.
const rotateTieWait = 50 * time.Millisecond

// NewFileSinkAppendRotating is NewFileSinkAppend with size-based rotation.
// Several processes may append to and rotate the same path: every write and
// every rotation happens under an exclusive flock on the active file, and a
// writer verifies under that lock that its descriptor is still the file at
// path before writing. A rotated segment therefore never receives a record
// after its rename, so a reader that has drained it to EOF has seen it all.
// The guarantee covers only cooperating numbat writers on a filesystem that
// honors flock between them.
func NewFileSinkAppendRotating(path string, rot FileRotation) (Sink, error) {
	if rot.MaxBytes <= 0 {
		return nil, fmt.Errorf("file sink: rotation size must be positive, got %d", rot.MaxBytes)
	}
	if rot.Keep < 1 {
		return nil, fmt.Errorf("file sink: rotation must keep at least one file, got %d", rot.Keep)
	}
	if rot.Log == nil {
		rot.Log = io.Discard
	}
	sink, err := NewFileSinkAppend(path)
	if err != nil {
		return nil, err
	}
	sink.(*rotatingFileSink).rot = rot
	return sink, nil
}

func newAppendSink(path string) (Sink, error) {
	s := &rotatingFileSink{path: path}
	if err := s.open(); err != nil {
		return nil, err
	}
	return s, nil
}

type rotatingFileSink struct {
	mu     sync.Mutex
	path   string
	rot    FileRotation
	file   *os.File
	closed bool
}

func (s *rotatingFileSink) open() error {
	sink, err := openFileSink(s.path, true)
	if err != nil {
		return err
	}
	s.file = sink.(*fileSink).file
	return nil
}

func (s *rotatingFileSink) reopen() {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}

func (s *rotatingFileSink) Write(p []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, os.ErrClosed
	}
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return s.writeActive(p)
	}
	defer func() {
		err = errors.Join(err, dir.Close())
	}()
	lock := syscall.LOCK_SH
	if s.rot.MaxBytes > 0 {
		lock = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(dir.Fd()), lock); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return 0, err
	}
	return s.writeActive(p)
}

func (s *rotatingFileSink) writeActive(p []byte) (int, error) {
	for range rotateReopenLimit {
		if s.file == nil {
			if err := s.open(); err != nil {
				return 0, err
			}
		}
		n, retry, err := s.writeLocked(p)
		if !retry {
			return n, err
		}
		s.reopen()
	}
	return 0, fmt.Errorf("file sink: %s was replaced %d times during one write", s.path, rotateReopenLimit)
}

// writeLocked writes p under the file lock. retry reports that the descriptor
// no longer names the active file and must be reopened before writing.
func (s *rotatingFileSink) writeLocked(p []byte) (n int, retry bool, err error) {
	file := s.file
	fd := int(file.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return 0, false, err
	}
	defer func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		if s.file == nil {
			if closeErr := file.Close(); closeErr != nil {
				retry = false
				err = errors.Join(err, closeErr)
			}
		}
	}()
	info, err := s.file.Stat()
	if err != nil {
		return 0, false, err
	}
	current, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, true, nil
	}
	if err != nil {
		return 0, false, err
	}
	if !os.SameFile(info, current) {
		return 0, true, nil
	}
	diag, _ := s.rot.Log.(*RotationDiagnostics)
	if s.rot.MaxBytes == 0 || (diag != nil && diag.flushing) {
		n, err = writeWholeOrRollback(s.file, p)
		return n, false, err
	}
	// A file already at the limit (rotation was just enabled, or a writer
	// stopped between its write and its rename) rotates before taking more.
	if info.Size() >= s.rot.MaxBytes {
		s.rotateLocked()
		if s.file == nil {
			return 0, true, nil
		}
		n, err = writeWholeOrRollback(s.file, p)
		return n, false, err
	}
	n, err = writeWholeOrRollback(s.file, p)
	if err != nil {
		return n, false, err
	}
	if after, err := s.file.Stat(); err == nil && after.Size() >= s.rot.MaxBytes {
		// The record is already durable; a failed rename is retried by the
		// next write's size check instead of failing this one.
		s.rotateLocked()
	}
	return n, false, nil
}

// rotateLocked renames the locked active file to its segment name and prunes
// old segments. The caller holds the lock, so no cooperating writer can add
// a record to the segment after the rename.
func (s *rotatingFileSink) rotateLocked() {
	if err := s.tryRotateLocked(); err != nil {
		logRotationFailure(s.rot.Log, s.path, err)
	}
}

func logRotationFailure(w io.Writer, path string, err error) {
	fmt.Fprintf(w, "file sink: rotate %s: %v\n", path, err)
}

func (s *rotatingFileSink) tryRotateLocked() error {
	retained, err := rotatedFiles(s.path)
	if err != nil {
		return err
	}
	if info, err := s.file.Stat(); err == nil {
		// Hold the lock until a new file would get a later mtime, so the
		// next segment cannot tie this one.
		for deadline := time.Now().Add(rotateTieWait); !fileClockNow().After(info.ModTime()) && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
	}
	name, err := rotatedName(s.path, time.Now().UnixNano(), retained)
	if err != nil {
		return err
	}
	if err := os.Rename(s.path, name); err != nil {
		return err
	}
	s.file = nil
	retained = append(retained, rotatedFile{path: name})
	pruneRotated(retained, s.rot.Keep, s.rot.Log)
	// ship waits while the input path is missing, so recreate the active
	// file now rather than at the next record.
	next, err := openFileSink(s.path, true)
	if err != nil {
		return err
	}
	return next.Close()
}

func (s *rotatingFileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}
