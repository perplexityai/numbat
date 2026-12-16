//go:build unix

package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func rotateRecord(writer string, i int) []byte {
	return fmt.Appendf(nil, `{"record_type":"event","writer":%q,"seq":%d}`+"\n", writer, i)
}

// rotationContents returns the retained segments oldest first, then the
// active file, as a single NDJSON stream.
func rotationContents(t *testing.T, path string) (segments []string, all []byte) {
	t.Helper()
	files, err := rotatedFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		segments = append(segments, f.path)
		all = append(all, data...)
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return segments, append(all, data...)
}

func TestFileSinkRotatesAtThreshold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	record := rotateRecord("a", 0)
	sink, err := NewFileSinkAppendRotating(path, FileRotation{MaxBytes: int64(3 * len(record)), Keep: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	for i := range 2 {
		if _, err := sink.Write(rotateRecord("a", i)); err != nil {
			t.Fatal(err)
		}
	}
	if segments, _ := rotationContents(t, path); len(segments) != 0 {
		t.Fatalf("rotated below the threshold: %v", segments)
	}
	if _, err := sink.Write(rotateRecord("a", 2)); err != nil {
		t.Fatal(err)
	}
	segments, _ := rotationContents(t, path)
	if len(segments) != 1 {
		t.Fatalf("segments = %v, want one at the threshold", segments)
	}
	if base := filepath.Base(segments[0]); len(base) != len("records.ndjson.")+19 {
		t.Errorf("segment name %q, want records.ndjson.<19 digits>", base)
	}
	info, err := os.Stat(segments[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, want := info.Size(), int64(3*len(record)); got != want {
		t.Errorf("segment size = %d, want %d", got, want)
	}
	if info.Mode().Perm() != fileSinkPerm {
		t.Errorf("segment mode = %o, want %o", info.Mode().Perm(), fileSinkPerm)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Errorf("active file after rotation: %v, %v; want an empty file", info, err)
	}
	if _, err := sink.Write(rotateRecord("a", 3)); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, rotateRecord("a", 3)) {
		t.Errorf("active file = %q, %v; want only the post-rotation record", data, err)
	}
}

func TestFileSinkRotatesOversizedExistingFileFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	old := bytes.Repeat(rotateRecord("old", 0), 4)
	if err := os.WriteFile(path, old, fileSinkPerm); err != nil {
		t.Fatal(err)
	}
	sink, err := NewFileSinkAppendRotating(path, FileRotation{MaxBytes: int64(len(old)), Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if _, err := sink.Write(rotateRecord("new", 0)); err != nil {
		t.Fatal(err)
	}
	segments, all := rotationContents(t, path)
	if len(segments) != 1 || !bytes.Equal(all, append(old, rotateRecord("new", 0)...)) {
		t.Errorf("segments=%v contents=%q", segments, all)
	}
}

func TestFileSinkPrunesOldestRotations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "records.ndjson")
	unrelated := []string{path + ".ship-state", path + ".bak", path + ".12a", path + ".1", path + ".00000000000000000001"}
	link := path + ".0000000000000000001"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range unrelated {
		if err := os.WriteFile(name, []byte("x"), fileSinkPerm); err != nil {
			t.Fatal(err)
		}
	}
	var log strings.Builder
	unrelated = append(unrelated, link)
	record := rotateRecord("a", 0)
	sink, err := NewFileSinkAppendRotating(path, FileRotation{MaxBytes: int64(len(record)), Keep: 2, Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	for i := range 5 {
		if _, err := sink.Write(rotateRecord("a", i)); err != nil {
			t.Fatal(err)
		}
	}
	segments, all := rotationContents(t, path)
	if len(segments) != 2 {
		t.Fatalf("segments = %v, want the newest 2", segments)
	}
	if want := append(rotateRecord("a", 3), rotateRecord("a", 4)...); !bytes.Equal(all, want) {
		t.Errorf("retained = %q, want records 3 and 4", all)
	}
	lines := strings.Split(strings.TrimSuffix(log.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("log = %q, want one line per deleted file", log.String())
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "file sink: removed rotated file "+path+".") || !strings.HasSuffix(line, "(keeping newest 2)") {
			t.Errorf("log line = %q", line)
		}
	}
	for _, name := range unrelated {
		if _, err := os.Stat(name); err != nil {
			t.Errorf("pruning touched %s: %v", name, err)
		}
	}
}

// Two sinks model two processes (collect and hook --listen) sharing a path:
// every record survives exactly once, untorn, and each writer's records stay
// in order across segments.
func TestFileSinkRotationTwoWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	const perWriter = 400
	rot := FileRotation{MaxBytes: 1500, Keep: 1000}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, name := range []string{"collect", "hook"} {
		sink, err := NewFileSinkAppendRotating(path, rot)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer sink.Close()
			for i := range perWriter {
				if _, err := sink.Write(rotateRecord(name, i)); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	segments, all := rotationContents(t, path)
	if len(segments) < 10 {
		t.Fatalf("only %d rotations; the test needs contention across rotations", len(segments))
	}
	next := map[string]int{}
	for _, line := range bytes.Split(bytes.TrimSuffix(all, []byte("\n")), []byte("\n")) {
		var rec struct {
			Writer string `json:"writer"`
			Seq    int    `json:"seq"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("torn record %q: %v", line, err)
		}
		if rec.Seq != next[rec.Writer] {
			t.Fatalf("%s record %d follows %d", rec.Writer, rec.Seq, next[rec.Writer]-1)
		}
		next[rec.Writer]++
	}
	if next["collect"] != perWriter || next["hook"] != perWriter {
		t.Fatalf("records = %v, want %d per writer", next, perWriter)
	}
	for _, segment := range segments {
		info, err := os.Stat(segment)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() < rot.MaxBytes {
			t.Errorf("segment %s rotated early at %d bytes", segment, info.Size())
		}
	}
}

func TestAppendFollowsPrunedRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	plain, err := NewFileSinkAppend(path)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	rotating, err := NewFileSinkAppendRotating(path, FileRotation{MaxBytes: 1, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer rotating.Close()
	for i := range 2 {
		if _, err := rotating.Write(rotateRecord("collect", i)); err != nil {
			t.Fatal(err)
		}
	}
	record := rotateRecord("hook", 0)
	if _, err := plain.Write(record); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, record) {
		t.Fatalf("active file = %q, %v; want %q", data, err, record)
	}
}

func TestMixedAppendBurst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	const writers = 100
	sinks := make([]Sink, writers)
	for i := range sinks {
		var err error
		if i%2 == 0 {
			sinks[i], err = NewFileSinkAppendRotating(path, FileRotation{MaxBytes: 1, Keep: 1024})
		} else {
			sinks[i], err = NewFileSinkAppend(path)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := sinks[i].Close(); err != nil {
				t.Errorf("close writer %d: %v", i, err)
			}
		})
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, sink := range sinks {
		wg.Go(func() {
			<-start
			if _, err := sink.Write(rotateRecord("hook", i)); err != nil {
				t.Errorf("writer %d: %v", i, err)
			}
		})
	}
	close(start)
	wg.Wait()
	_, all := rotationContents(t, path)
	for i := range writers {
		if n := bytes.Count(all, rotateRecord("hook", i)); n != 1 {
			t.Errorf("writer %d: got %d records, want one", i, n)
		}
	}
}

func TestAppendWithoutDirectoryReadPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode 0300 directories")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "records.ndjson")
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
	sink, err := NewFileSinkAppend(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	record := rotateRecord("hook", 0)
	if _, err := sink.Write(record); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, record) {
		t.Fatalf("active file = %q, %v; want %q", data, err, record)
	}
}

func TestAppendWriteAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	sink, err := NewFileSinkAppend(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := sink.Write(rotateRecord("hook", 0)); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close = %d, %v; want 0, closed", n, err)
	}
}

func TestRotationClosesSegmentBeforeIdle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	sink, err := NewFileSinkAppendRotating(path, FileRotation{MaxBytes: 1, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	file := sink.(*rotatingFileSink).file
	if _, err := sink.Write(rotateRecord("collect", 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("rotated descriptor Stat = %v, want closed", err)
	}
}

func TestPruneFailuresSummarized(t *testing.T) {
	dir := t.TempDir()
	files := make([]rotatedFile, 101)
	for i := range files {
		files[i].path = filepath.Join(dir, fmt.Sprintf("records.%019d", i))
		if err := os.Mkdir(files[i].path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(files[i].path, "child"), nil, fileSinkPerm); err != nil {
			t.Fatal(err)
		}
	}
	var log RotationDiagnostics
	pruneRotated(files, 1, &log)
	var records bytes.Buffer
	em := NewWithSinkAndDiagnostics(nopCloseSink{&records}, "test")
	log.Flush(em)
	if bytes.Count(records.Bytes(), []byte("\n")) != 1 || !strings.Contains(records.String(), "failed to remove 100") || !strings.Contains(records.String(), files[0].path) {
		t.Fatalf("summary = %q", records.String())
	}
}

func TestRotationExhaustionKeepsAppending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	if err := os.WriteFile(path+".9999999999999999999", nil, fileSinkPerm); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	sink, err := NewFileSinkAppendRotating(path, FileRotation{MaxBytes: 1, Keep: 1, Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	record := rotateRecord("hook", 1)
	for range 2 {
		if _, err := sink.Write(record); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, bytes.Repeat(record, 2)) {
		t.Fatalf("active records = %q, %v", data, err)
	}
	if !strings.Contains(log.String(), "no remaining 19-digit suffix") {
		t.Fatalf("missing warning: %q", log.String())
	}
}

func TestRotatedNameErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := rotatedName(filepath.Join(dir, strings.Repeat("a", 240)), 0, nil); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("long basename: %v", err)
	}
	path := filepath.Join(dir, "records.ndjson")
	for i := range 64 {
		if err := os.Mkdir(fmt.Sprintf("%s.%019d", path, i), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rotatedName(path, 0, nil); err == nil {
		t.Fatal("unbounded collision search")
	}
	if _, err := rotatedName(path, 0, []rotatedFile{{seq: 9_999_999_999_999_999_999}}); err == nil {
		t.Fatal("accepted a 20-digit name")
	}
}

func TestFileSinkRotationRejectsInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	for _, rot := range []FileRotation{{MaxBytes: 0, Keep: 1}, {MaxBytes: 10, Keep: 0}} {
		if _, err := NewFileSinkAppendRotating(path, rot); err == nil {
			t.Errorf("%+v accepted", rot)
		}
	}
}
