package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
)

// resumeOldestUndrainedRotated anchors the cursor to the oldest retained
// segment after the checkpoint can no longer identify the next input.
func (c *shipCursor) resumeOldestUndrainedRotated(ctx context.Context, inputPath string, stderr io.Writer) (bool, error) {
	nextID, err := rotatedShipCandidate{}.nextRotatedShipFileID(ctx, inputPath, c.checkpoint.DrainedFileIDs)
	if err != nil {
		return false, err
	}
	if nextID == "" {
		return false, nil
	}
	drained := append([]string(nil), c.checkpoint.DrainedFileIDs...)
	c.checkpoint = newShipCheckpoint(c.checkpoint.DestinationSHA256, nextID, 0, nil)
	c.checkpoint.DrainedFileIDs = drained
	c.rotationEOFID = ""
	c.rotationEOFOffset = 0
	if err := c.checkpoint.markShipSegmentsPassed(ctx, inputPath, false); err != nil {
		return false, err
	}
	fmt.Fprintf(stderr, "ship: re-anchored to %s in the retained rotation backlog; records may be delivered again\n", nextID)
	return true, nil
}

// markShipSegmentsPassed records, on an offset-0 checkpoint, the retained
// segments ordered before its file: every segment for the active file, and
// for a rotated segment those with strictly older timestamps. Equal timestamps
// stay unmarked so coarse filesystems favor replay over skipping a segment.
func (cp *shipCheckpoint) markShipSegmentsPassed(ctx context.Context, inputPath string, active bool) error {
	candidates, err := retainedShipSegments(ctx, inputPath)
	if err != nil {
		return err
	}
	var target *rotatedShipCandidate
	for i := range candidates {
		if candidates[i].fileID == cp.FileID {
			target = &candidates[i]
		}
	}
	passed := []string{}
	for _, candidate := range candidates {
		// A segment already gone passes nothing, which can replay retained
		// segments but never skips one.
		if active || (target != nil && rotatedCandidateStrictlyOlder(candidate, *target)) {
			passed = append(passed, candidate.drainedID)
		}
	}
	if len(passed) > maxShipDrainedFileIDs {
		cp.PassedFileIDs = nil
		return nil
	}
	cp.PassedFileIDs = passed
	return nil
}

// reanchorShipStart moves an offset-0 checkpoint without a content guard to
// the oldest retained segment it has neither drained nor passed. Only rotation
// of the checkpointed file adds such a segment, so the file's records now
// start there even when a newer file reuses the checkpointed identity.
func reanchorShipStart(ctx context.Context, inputPath string, cursor *shipCursor) (bool, error) {
	cp := cursor.checkpoint
	if cp.FileID == "" || cp.Offset != 0 || cp.GuardBytes != 0 || cp.PassedFileIDs == nil {
		return false, nil
	}
	known := append(append([]string(nil), cp.DrainedFileIDs...), cp.PassedFileIDs...)
	nextID, err := rotatedShipCandidate{}.nextRotatedShipFileID(ctx, inputPath, known)
	if err != nil {
		if activeMatchesCheckpoint(inputPath, cp) {
			return false, nil
		}
		return false, err
	}
	if nextID == "" || nextID == cp.FileID {
		return false, nil
	}
	drained := append([]string(nil), cp.DrainedFileIDs...)
	cursor.checkpoint = newShipCheckpoint(cp.DestinationSHA256, nextID, 0, nil)
	cursor.checkpoint.DrainedFileIDs = drained
	cursor.rotationEOFID = ""
	cursor.rotationEOFOffset = 0
	return true, cursor.checkpoint.markShipSegmentsPassed(ctx, inputPath, false)
}

func activeMatchesCheckpoint(path string, checkpoint shipCheckpoint) bool {
	active, err := openShipInput(path)
	if err != nil {
		return false
	}
	defer active.Close()
	activeID, err := shipFileIdentity(active)
	if err != nil {
		return false
	}
	matches, err := shipCheckpointMatches(active, activeID, checkpoint)
	return err == nil && matches
}

func isShipRecordFile(f *os.File) (bool, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	line, err := readShipLine(bufio.NewReader(io.LimitReader(f, maxShipRecordBytes+1)), maxShipRecordBytes, nil)
	if errors.Is(err, errShipRecordTooLarge) {
		return line.complete || shipFileEndsWithNewline(f), nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if !line.complete {
		return false, nil
	}
	var record struct {
		RecordType string `json:"record_type"`
	}
	if json.Unmarshal(line.bytes, &record) != nil || record.RecordType == "" {
		return false, nil
	}
	return true, nil
}

func shipFileEndsWithNewline(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false
	}
	last := make([]byte, 1)
	_, err = f.ReadAt(last, info.Size()-1)
	return err == nil && last[0] == '\n'
}

func appendShipFileID(ids []string, id string, limit int) []string {
	out := append([]string(nil), ids...)
	if id != "" && !containsShipFileID(out, id) {
		out = append(out, id)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func containsShipFileID(ids []string, id string) bool {
	if id == "" {
		return false
	}
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

// shipDrainedFileID combines the platform file identity with a bounded content
// fingerprint. File identities can be reused after deletion; size plus prefix
// and tail samples distinguish a new segment without hashing the whole file on
// every rotation scan.
func shipDrainedFileID(f *os.File) (string, error) {
	id, err := shipFileIdentity(f)
	if err != nil {
		return "", err
	}
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := info.Size()
	h := sha256.New()
	var sizeBytes [8]byte
	binary.BigEndian.PutUint64(sizeBytes[:], uint64(size))
	_, _ = h.Write(sizeBytes[:])

	prefixBytes := min(int64(shipGuardBytes), size)
	if err := hashShipFileRange(h, f, 0, prefixBytes); err != nil {
		return "", err
	}
	if size > prefixBytes {
		tailBytes := min(int64(shipGuardBytes), size)
		if err := hashShipFileRange(h, f, size-tailBytes, tailBytes); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s:%x:%s", id, uint64(size), hex.EncodeToString(h.Sum(nil))), nil
}

func hashShipFileRange(dst io.Writer, f *os.File, offset, size int64) error {
	if size == 0 {
		return nil
	}
	buf := make([]byte, int(size))
	if _, err := f.ReadAt(buf, offset); err != nil {
		return err
	}
	n, err := dst.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

func shipCheckpointMatches(f *os.File, fileID string, checkpoint shipCheckpoint) (bool, error) {
	if checkpoint.FileID == "" && checkpoint.Offset == 0 {
		return true, nil
	}
	if checkpoint.FileID != "" && fileID != "" && checkpoint.FileID != fileID {
		return false, nil
	}
	return shipCheckpointContentMatches(f, checkpoint)
}

func shipCheckpointContentMatches(f *os.File, checkpoint shipCheckpoint) (bool, error) {
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if checkpoint.Offset > info.Size() || checkpoint.GuardOffset+int64(checkpoint.GuardBytes) > info.Size() {
		return false, nil
	}
	if checkpoint.GuardBytes == 0 {
		return true, nil
	}
	guard := make([]byte, checkpoint.GuardBytes)
	if _, err := f.ReadAt(guard, checkpoint.GuardOffset); err != nil {
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	sum := sha256.Sum256(guard)
	return hex.EncodeToString(sum[:]) == checkpoint.GuardSHA256, nil
}

// shipLineRead is the outcome of reading one NDJSON record. bytes holds an
// in-limit record; tail retains the bounded checkpoint guard for an oversized
// record. consumed includes the terminating newline, and complete distinguishes
// a finished record from a line that may still be growing.
type shipLineRead struct {
	bytes    []byte
	tail     []byte
	consumed int64
	complete bool
}

func readShipLine(br *bufio.Reader, maxBytes int, sum hash.Hash) (shipLineRead, error) {
	var out shipLineRead
	for {
		fragment, err := br.ReadSlice('\n')
		out.consumed += int64(len(fragment))
		if sum != nil {
			_, _ = sum.Write(fragment)
		}
		if len(out.bytes)+len(fragment) > maxBytes {
			// Keep counting through the newline without retaining the full record.
			out.tail = appendShipTail(out.tail, out.bytes)
			out.tail = appendShipTail(out.tail, fragment)
			out.bytes = nil
			for errors.Is(err, bufio.ErrBufferFull) {
				fragment, err = br.ReadSlice('\n')
				out.consumed += int64(len(fragment))
				if sum != nil {
					_, _ = sum.Write(fragment)
				}
				out.tail = appendShipTail(out.tail, fragment)
			}
			out.complete = err == nil
			return out, fmt.Errorf("NDJSON record exceeds %d-byte limit: %w", maxBytes, errShipRecordTooLarge)
		}
		out.bytes = append(out.bytes, fragment...)
		switch {
		case err == nil:
			out.complete = true
			return out, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return out, err
		}
	}
}

func appendShipTail(tail, p []byte) []byte {
	if len(p) >= shipGuardBytes {
		return append(tail[:0], p[len(p)-shipGuardBytes:]...)
	}
	if overflow := len(tail) + len(p) - shipGuardBytes; overflow > 0 {
		copy(tail, tail[overflow:])
		tail = tail[:len(tail)-overflow]
	}
	return append(tail, p...)
}

func shipBatchStillOnDisk(f *os.File, offset, consumed int64, want []byte) (bool, error) {
	if consumed <= 0 {
		return true, nil
	}
	sum := sha256.New()
	buf := make([]byte, 64<<10)
	remaining := consumed
	for remaining > 0 {
		chunk := buf
		if remaining < int64(len(chunk)) {
			chunk = chunk[:remaining]
		}
		n, err := f.ReadAt(chunk, offset+consumed-remaining)
		if n > 0 {
			_, _ = sum.Write(chunk[:n])
			remaining -= int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
	}
	return bytes.Equal(sum.Sum(nil), want), nil
}
