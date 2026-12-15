package output

import (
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

// rotatedFile is one retained segment, ordered by its numeric suffix.
type rotatedFile struct {
	path string
	seq  uint64
}

// rotatedFiles lists regular files named PATH.<19 digits>, oldest first. Other
// same-prefix files, such as PATH.ship-state, are never rotation segments.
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
		if seq > 9_999_999_999_999_999_999 {
			return "", fmt.Errorf("file sink: no remaining 19-digit suffix for %s", path)
		}
		name := fmt.Sprintf("%s.%019d", path, seq)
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
	for _, f := range files[:len(files)-keep] {
		if err := os.Remove(f.path); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(w, "file sink: remove rotated file %s: %v\n", f.path, err)
			continue
		}
		fmt.Fprintf(w, "file sink: removed rotated file %s (keeping newest %d)\n", f.path, keep)
	}
}
