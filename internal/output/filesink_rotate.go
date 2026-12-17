package output

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// FileRotation configures size-based rotation of an append-mode records file.
// A rotated segment is renamed to PATH.<19-digit Unix nanoseconds>, a
// same-directory name that `numbat ship` drains before the new active file.
type FileRotation struct {
	// MaxBytes rotates the active file once a write leaves it at least this
	// large. A record is never split, so a segment can exceed it by one record.
	MaxBytes int64
	// Keep is the number of rotated segments retained; older ones are deleted.
	Keep int
	// Log receives one line per deleted segment and any rotation failure.
	Log io.Writer
}

type RotationDiagnostics struct {
	first    string
	removed  int
	failed   int
	flushing bool
}

func (d *RotationDiagnostics) Write(p []byte) (int, error) {
	if d.first == "" {
		d.first = string(bytes.TrimSuffix(p, []byte("\n")))
	}
	return len(p), nil
}

func (d *RotationDiagnostics) summary() string {
	if d.removed == 0 && d.failed == 0 {
		return d.first
	}
	message := fmt.Sprintf("file sink: removed rotated files: %d; failed to remove %d", d.removed, d.failed)
	if d.first != "" {
		message += "; first error: " + d.first
	}
	return message
}

func (d *RotationDiagnostics) Flush(em *Emitter) {
	message := d.summary()
	if message == "" {
		return
	}
	d.flushing = true
	defer func() { *d = RotationDiagnostics{} }()
	em.Diag("warn", message)
}

// rotatedFile is one retained segment, ordered by its numeric suffix.
type rotatedFile struct {
	path string
	seq  uint64
}

func rotatedFiles(path string) ([]rotatedFile, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)+"."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []rotatedFile
	for _, entry := range entries {
		suffix, ok := strings.CutPrefix(entry.Name(), base)
		if !ok || len(suffix) != 19 || strings.Trim(suffix, "0123456789") != "" || entry.Type() != 0 {
			continue
		}
		info, err := entry.Info()
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		seq, err := strconv.ParseUint(suffix, 10, 64)
		if err != nil {
			continue
		}
		files = append(files, rotatedFile{path: filepath.Join(dir, entry.Name()), seq: seq})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].seq == files[j].seq {
			return files[i].path < files[j].path
		}
		return files[i].seq < files[j].seq
	})
	return files, nil
}

// rotatedName returns a fixed-width name ordered after every retained segment,
// so name order matches rotation order even if the wall clock steps back.
func rotatedName(path string, now int64, retained []rotatedFile) (string, error) {
	seq := uint64(max(now, 0))
	if n := len(retained); n > 0 && retained[n-1].seq >= seq {
		seq = retained[n-1].seq + 1
	}
	for range 64 {
		suffix := fmt.Sprintf("%019d", seq)
		if len(suffix) != 19 {
			return "", fmt.Errorf("file sink: no remaining 19-digit suffix for %s", path)
		}
		name := path + "." + suffix
		if _, err := os.Lstat(name); os.IsNotExist(err) {
			return name, nil
		} else if err != nil {
			return "", err
		}
		seq++
	}
	return "", fmt.Errorf("file sink: 64 consecutive rotation names occupied for %s", path)
}

// pruneRotated deletes all but the newest keep segments.
func pruneRotated(files []rotatedFile, keep int, w io.Writer) {
	if len(files) <= keep {
		return
	}
	d, buffered := w.(*RotationDiagnostics)
	if !buffered {
		d = &RotationDiagnostics{}
	}
	for _, f := range files[:len(files)-keep] {
		if err := os.Remove(f.path); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if d.first == "" {
				d.first = err.Error()
			}
			d.failed++
			continue
		}
		if buffered {
			d.removed++
		} else {
			fmt.Fprintf(w, "file sink: removed rotated file %s (keeping newest %d)\n", f.path, keep)
		}
	}
	if !buffered && d.failed > 0 {
		fmt.Fprintf(w, "file sink: failed to remove %d rotated files; first error: %s\n", d.failed, d.first)
	}
}
