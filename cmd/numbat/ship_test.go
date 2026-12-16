package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perplexityai/numbat/internal/output"
)

const testShipDestination = "test-destination"

type flakySink struct {
	srv      *httptest.Server
	healthy  atomic.Bool
	attempts atomic.Int64
	mu       sync.Mutex
	accepted map[string]int
	lines    [][]byte
}

func newFlakySink() *flakySink {
	f := &flakySink{accepted: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.attempts.Add(1)
		body, _ := io.ReadAll(r.Body)
		if !f.healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.mu.Lock()
		for _, id := range eventIDs(body) {
			f.accepted[id]++
		}
		for _, line := range bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n")) {
			f.lines = append(f.lines, append([]byte(nil), line...))
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	return f
}

func (f *flakySink) deliveredLines() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.lines...)
}

func (f *flakySink) uniqueDelivered() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.accepted)
}

func eventIDs(ndjson []byte) []string {
	var out []string
	for _, line := range bytes.Split(ndjson, []byte{'\n'}) {
		var rec struct {
			EventID string `json:"event_id"`
		}
		if json.Unmarshal(line, &rec) == nil && rec.EventID != "" {
			out = append(out, rec.EventID)
		}
	}
	return out
}

func writeSpool(t *testing.T, path, prefix string, n int) int64 {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open input: %v", err)
	}
	defer f.Close()
	for i := 1; i <= n; i++ {
		line := fmt.Sprintf(`{"record_type":"event","event_id":"%s-%d"}`+"\n", prefix, i)
		if _, err := f.WriteString(line); err != nil {
			t.Fatalf("write input: %v", err)
		}
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat input: %v", err)
	}
	return info.Size()
}

func appendRaw(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open input: %v", err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		t.Fatalf("append input: %v", err)
	}
}

func newSinkFactory(url string) shipSinkFactory {
	return func(ctx context.Context) (output.Sink, error) {
		return buildSink(sinkConfig{
			modes:         []string{outputModeHTTP},
			defaultMode:   outputModeHTTP,
			httpURL:       url,
			httpBatch:     maxShipBatchBytes + 1,
			httpMaxBuffer: shipHTTPBufferBytes,
			httpTimeout:   5 * time.Second,
			httpAuth:      output.AuthNone,
			httpClient:    shipHTTPClient(ctx, 5*time.Second),
		}, io.Discard)
	}
}

func newTestShipCursor() shipCursor {
	return shipCursor{checkpoint: newShipCheckpoint(testShipDestination, "", 0, nil)}
}

func TestShipZeroLossAcrossOutage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	size := writeSpool(t, inputPath, "g1", 1000)

	sink := newFlakySink()
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	cursor := newTestShipCursor()

	sink.healthy.Store(false)
	cursor, err := drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err == nil {
		t.Fatal("drain during outage returned no error")
	}
	if cursor.checkpoint.Offset != 0 || sink.uniqueDelivered() != 0 {
		t.Fatalf("outage advanced offset=%d or delivered=%d", cursor.checkpoint.Offset, sink.uniqueDelivered())
	}
	if got := sink.attempts.Load(); got != 1 {
		t.Fatalf("HTTP attempts during one failed pass = %d, want 1", got)
	}

	sink.healthy.Store(true)
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err != nil {
		t.Fatalf("drain after recovery: %v", err)
	}
	if cursor.checkpoint.Offset != size || sink.uniqueDelivered() != 1000 {
		t.Fatalf("recovery offset=%d/%d delivered=%d/1000", cursor.checkpoint.Offset, size, sink.uniqueDelivered())
	}

	before := sink.attempts.Load()
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err != nil || cursor.checkpoint.Offset != size || sink.attempts.Load() != before {
		t.Fatalf("caught-up drain changed state: offset=%d attempts=%d err=%v", cursor.checkpoint.Offset, sink.attempts.Load(), err)
	}
	restored, err := readShipCursor(statePath, testShipDestination)
	if err != nil || restored.checkpoint.Offset != size {
		t.Fatalf("restored offset=%d, want %d; err=%v", restored.checkpoint.Offset, size, err)
	}
}

func TestShipSplitsRejectedBatchAtRecordBoundaries(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	size := writeSpool(t, inputPath, "split", 5)
	want, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(want, []byte{'\n'})
	maxRequestBytes := len(lines[0]) + len(lines[1])

	var mu sync.Mutex
	var attempts [][]byte
	var accepted bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		mu.Lock()
		attempts = append(attempts, bytes.Clone(body))
		if len(body) <= maxRequestBytes {
			_, _ = accepted.Write(body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Unlock()
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}))
	defer srv.Close()

	cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, newSinkFactory(srv.URL), io.Discard)
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if cursor.checkpoint.Offset != size {
		t.Fatalf("offset=%d, want %d", cursor.checkpoint.Offset, size)
	}
	restored, err := readShipCursor(statePath, testShipDestination)
	if err != nil {
		t.Fatal(err)
	}
	if restored.checkpoint.Offset != size {
		t.Fatalf("persisted offset=%d, want %d", restored.checkpoint.Offset, size)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(attempts) < 3 {
		t.Fatalf("requests=%d, want an initial rejection and smaller retries", len(attempts))
	}
	if !bytes.Equal(attempts[0], want) {
		t.Fatalf("initial request changed bytes:\n got %q\nwant %q", attempts[0], want)
	}
	for _, body := range attempts {
		if len(body) == 0 || body[len(body)-1] != '\n' {
			t.Fatalf("request does not end at an NDJSON boundary: %q", body)
		}
		for _, line := range bytes.Split(bytes.TrimSuffix(body, []byte{'\n'}), []byte{'\n'}) {
			if !json.Valid(line) {
				t.Fatalf("request contains a partial record: %q", body)
			}
		}
	}
	if !bytes.Equal(accepted.Bytes(), want) {
		t.Fatalf("accepted records changed order or bytes:\n got %q\nwant %q", accepted.Bytes(), want)
	}
}

func TestShipSkipsSingleRejectedRecord(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	prefix := []byte(`{"event_id":"before"}` + "\n")
	rejected := []byte(fmt.Sprintf(`{"event_id":"large","pad":"%s"}`+"\n", strings.Repeat("x", 256)))
	suffix := []byte(`{"event_id":"after"}` + "\n")
	input := bytes.Join([][]byte{prefix, rejected, suffix}, nil)
	appendRaw(t, inputPath, input)

	var attempts atomic.Int64
	var mu sync.Mutex
	var accepted bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		attempts.Add(1)
		if len(body) > len(prefix) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		mu.Lock()
		_, _ = accepted.Write(body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var logs bytes.Buffer
	cursor, err := drainAvailable(context.Background(), inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, newSinkFactory(srv.URL), &logs)
	if err != nil || cursor.checkpoint.Offset != int64(len(input)) {
		t.Fatalf("drain: offset=%d want=%d err=%v", cursor.checkpoint.Offset, len(input), err)
	}
	restored, err := readShipCursor(statePath, testShipDestination)
	if err != nil || restored.checkpoint.Offset != int64(len(input)) {
		t.Fatalf("persisted offset=%d want=%d err=%v", restored.checkpoint.Offset, len(input), err)
	}
	for _, detail := range []string{inputPath, "HTTP 413", fmt.Sprintf("%d-byte", len(rejected)), fmt.Sprintf("offset %d", len(prefix)), "skipped"} {
		if !strings.Contains(logs.String(), detail) {
			t.Fatalf("skip diagnostic lacks %q: %s", detail, &logs)
		}
	}
	attempted := attempts.Load()
	if _, err := drainAvailable(context.Background(), inputPath, statePath, restored, maxShipBatchBytes, newSinkFactory(srv.URL), &logs); err != nil || attempts.Load() != attempted {
		t.Fatalf("restart retried checkpointed records: requests=%d want=%d err=%v", attempts.Load(), attempted, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := bytes.Join([][]byte{prefix, suffix}, nil); !bytes.Equal(accepted.Bytes(), want) {
		t.Fatalf("accepted=%q, want prefix and suffix %q", accepted.Bytes(), want)
	}
}

func TestReadShipBatchRespectsByteLimit(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "records.ndjson")
	lines := [][]byte{
		[]byte(`{"event_id":"before"}` + "\n"),
		[]byte(`{"event_id":"larger-than-batch-limit"}` + "\n"),
		[]byte(`{"event_id":"after"}` + "\n"),
	}
	appendRaw(t, inputPath, bytes.Join(lines, nil))
	checkpoint := newTestShipCursor().checkpoint
	for _, want := range lines {
		batch, err := readShipBatch(inputPath, checkpoint, int64(len(lines[0])+1))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(batch.blob, want) || batch.n != int64(len(want)) {
			t.Fatalf("batch=%q bytes=%d, want single intact record %q", batch.blob, batch.n, want)
		}
		checkpoint = newShipCheckpoint(testShipDestination, batch.fileID, checkpoint.Offset+batch.n, batch.blob)
	}
}

func TestShipRetainsLargeToolRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ndjson")
	record := []byte(`{"tool_result":"` + strings.Repeat("x", 9<<20) + `TAIL"}` + "\n")
	appendRaw(t, path, record)
	batch, err := readShipBatch(path, newTestShipCursor().checkpoint, maxShipBatchBytes)
	if err != nil {
		t.Fatal(err)
	}
	if batch.skippedOversized || !bytes.Equal(batch.blob, record) {
		t.Fatal("large tool record was skipped or changed")
	}
}

func TestShipStopsBetweenSplitRequests(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	size := writeSpool(t, inputPath, "cancel", 4)

	var attempts atomic.Int64
	var acceptedBytes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		attempts.Add(1)
		if n == size {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		acceptedBytes.Add(n)
		cancel()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	factory := newSinkFactory(srv.URL)
	requests := func(context.Context) (output.Sink, error) {
		return factory(t.Context())
	}
	cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, requests, io.Discard)
	if !errors.Is(err, context.Canceled) || attempts.Load() != 2 {
		t.Fatalf("requests=%d err=%v, want cancellation after the first split request", attempts.Load(), err)
	}
	if cursor.checkpoint.Offset != acceptedBytes.Load() || cursor.checkpoint.Offset <= 0 || cursor.checkpoint.Offset >= size {
		t.Fatalf("offset=%d accepted=%d, want acknowledged proper prefix of %d", cursor.checkpoint.Offset, acceptedBytes.Load(), size)
	}
	restored, err := readShipCursor(statePath, testShipDestination)
	if err != nil || restored.checkpoint.Offset != cursor.checkpoint.Offset {
		t.Fatalf("in-flight success not persisted: offset=%d want=%d err=%v", restored.checkpoint.Offset, cursor.checkpoint.Offset, err)
	}
}

func TestShipDetectsRotation(t *testing.T) {
	tests := []struct {
		name   string
		rotate func(t *testing.T, path string)
	}{
		{
			name: "truncate shorter",
			rotate: func(t *testing.T, path string) {
				t.Helper()
				if err := os.Truncate(path, 0); err != nil {
					t.Fatal(err)
				}
				writeSpool(t, path, "new", 3)
			},
		},
		{
			name: "truncate and regrow larger",
			rotate: func(t *testing.T, path string) {
				t.Helper()
				if err := os.Truncate(path, 0); err != nil {
					t.Fatal(err)
				}
				writeSpool(t, path, "new", 30)
			},
		},
		{
			name: "replace with larger file",
			rotate: func(t *testing.T, path string) {
				t.Helper()
				if err := os.Rename(path, path+".1"); err != nil {
					t.Fatal(err)
				}
				writeSpool(t, path, "new", 30)
			},
		},
		{
			name: "copytruncate with retained file",
			rotate: func(t *testing.T, path string) {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path+".1", data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(path, 0); err != nil {
					t.Fatal(err)
				}
				writeSpool(t, path, "new", 30)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			inputPath := filepath.Join(dir, "records.ndjson")
			statePath := filepath.Join(dir, "records.ship-state")
			writeSpool(t, inputPath, "old", 10)

			sink := newFlakySink()
			sink.healthy.Store(true)
			defer sink.srv.Close()
			factory := newSinkFactory(sink.srv.URL)
			cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, io.Discard)
			if err != nil {
				t.Fatalf("initial drain: %v", err)
			}

			tt.rotate(t, inputPath)
			newInfo, err := os.Stat(inputPath)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
				if err != nil {
					t.Fatalf("drain after rotation pass %d: %v", i+1, err)
				}
			}
			if cursor.checkpoint.Offset != newInfo.Size() {
				t.Fatalf("offset after rotation=%d, want %d", cursor.checkpoint.Offset, newInfo.Size())
			}
			want := 13
			if strings.Contains(tt.name, "larger") || strings.Contains(tt.name, "copytruncate") {
				want = 40
			}
			if got := sink.uniqueDelivered(); got != want {
				t.Fatalf("unique delivered=%d, want %d", got, want)
			}
		})
	}
}

func TestShipResumesAfterFileIdentityChange(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	writeSpool(t, inputPath, "old", 10)

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	if _, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, io.Discard); err != nil {
		t.Fatalf("initial drain: %v", err)
	}

	cursor, err := readShipCursor(statePath, testShipDestination)
	if err != nil {
		t.Fatal(err)
	}
	cursor.checkpoint.FileID = "remounted:" + cursor.checkpoint.FileID
	size := writeSpool(t, inputPath, "new", 3)
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err != nil {
		t.Fatalf("drain after identity change: %v", err)
	}
	if cursor.checkpoint.Offset != size {
		t.Fatalf("offset=%d, want %d", cursor.checkpoint.Offset, size)
	}
	if got, unique := len(sink.deliveredLines()), sink.uniqueDelivered(); got != 13 || unique != 13 {
		t.Fatalf("delivered=%d unique=%d, want 13 with no replay", got, unique)
	}
}

func TestShipDrainsRetainedRotationAfterOutage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	writeSpool(t, inputPath, "old", 100)

	sink := newFlakySink()
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	cursor := newTestShipCursor()
	sink.healthy.Store(false)
	cursor, err := drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err == nil || cursor.checkpoint.Offset != 0 || cursor.checkpoint.FileID == "" {
		t.Fatalf("outage state offset=%d file_id=%q err=%v", cursor.checkpoint.Offset, cursor.checkpoint.FileID, err)
	}
	if err := os.Rename(inputPath, inputPath+".1"); err != nil {
		t.Fatal(err)
	}
	newSize := writeSpool(t, inputPath, "new", 10)

	sink.healthy.Store(true)
	for i := 0; i < 2; i++ {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatalf("recovery pass %d: %v", i+1, err)
		}
	}
	if got := sink.uniqueDelivered(); got != 110 {
		t.Fatalf("delivered=%d, want all 110 records across rotation", got)
	}
	if cursor.checkpoint.Offset != newSize {
		t.Fatalf("active offset=%d, want %d", cursor.checkpoint.Offset, newSize)
	}
}

func TestShipDrainsMultipleRetainedRotationsAfterOutage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	writeSpool(t, inputPath, "oldest", 100)

	sink := newFlakySink()
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	cursor := newTestShipCursor()
	sink.healthy.Store(false)
	cursor, err := drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err == nil {
		t.Fatal("drain during outage returned no error")
	}

	if err := os.Rename(inputPath, inputPath+".2"); err != nil {
		t.Fatal(err)
	}
	writeSpool(t, inputPath, "middle", 10)
	if err := os.Rename(inputPath, inputPath+".1"); err != nil {
		t.Fatal(err)
	}
	activeSize := writeSpool(t, inputPath, "active", 5)

	sink.healthy.Store(true)
	for i := 0; i < 2; i++ {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatalf("recovery pass %d: %v", i+1, err)
		}
	}
	cursor, err = readShipCursor(statePath, testShipDestination)
	if err != nil {
		t.Fatalf("restart state: %v", err)
	}
	for i := 2; i < 4; i++ {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatalf("recovery pass %d after restart: %v", i+1, err)
		}
	}
	if got := sink.uniqueDelivered(); got != 115 {
		t.Fatalf("delivered=%d, want all 115 records across two rotations", got)
	}
	if cursor.checkpoint.Offset != activeSize || len(cursor.checkpoint.DrainedFileIDs) != 0 {
		t.Fatalf("active checkpoint offset=%d/%d drained=%v", cursor.checkpoint.Offset, activeSize, cursor.checkpoint.DrainedFileIDs)
	}
}

func TestShipDrainsRetainedCopytruncateAfterOutage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	writeSpool(t, inputPath, "old", 100)

	sink := newFlakySink()
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	cursor := newTestShipCursor()
	sink.healthy.Store(false)
	cursor, err := drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err == nil || cursor.checkpoint.GuardBytes == 0 {
		t.Fatalf("outage did not persist pending fingerprint: guard=%d err=%v", cursor.checkpoint.GuardBytes, err)
	}
	old, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inputPath+".1", old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(inputPath, 0); err != nil {
		t.Fatal(err)
	}
	newSize := writeSpool(t, inputPath, "new", 10)

	sink.healthy.Store(true)
	for i := 0; i < 2; i++ {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatalf("recovery pass %d: %v", i+1, err)
		}
	}
	if got := sink.uniqueDelivered(); got != 110 {
		t.Fatalf("delivered=%d, want all 110 records across copytruncate", got)
	}
	if cursor.checkpoint.Offset != newSize {
		t.Fatalf("active offset=%d, want %d", cursor.checkpoint.Offset, newSize)
	}
}

func TestShipPrefersRotatedFileIdentityOverCopiedPrefix(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	writeSpool(t, inputPath, "old", 10)

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inputPath+".0", prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	// Make the copied prefix unambiguously older. Equal mtimes intentionally
	// favor replay because skipping an ambiguous segment could lose records.
	oldTime := time.Now().Add(-time.Hour)
	if err := os.Chtimes(inputPath+".0", oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	writeSpool(t, inputPath, "old-tail", 1)
	if err := os.Rename(inputPath, inputPath+".1"); err != nil {
		t.Fatal(err)
	}
	writeSpool(t, inputPath, "new", 1)

	for i := 0; i < 2; i++ {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatalf("rotation pass %d: %v", i+1, err)
		}
	}
	if got := sink.uniqueDelivered(); got != 12 {
		t.Fatalf("delivered=%d, want copied prefix ignored and both tail records delivered", got)
	}
}

func TestShipOversizedBatchLineStillShips(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	const batchCap = 64
	big := fmt.Sprintf(`{"record_type":"event","event_id":"big","pad":"%s"}`, strings.Repeat("x", 200)) + "\n"
	small := `{"record_type":"event","event_id":"small"}` + "\n"
	appendRaw(t, inputPath, []byte(big+small))

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), batchCap, newSinkFactory(sink.srv.URL), io.Discard)
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if cursor.checkpoint.Offset != int64(len(big+small)) || sink.uniqueDelivered() != 2 {
		t.Fatalf("offset=%d/%d delivered=%d/2", cursor.checkpoint.Offset, len(big+small), sink.uniqueDelivered())
	}
}

func TestShipBoundsOversizedRecord(t *testing.T) {
	line, err := readShipLine(bufio.NewReader(strings.NewReader("12345\n")), 4, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("readShipLine error=%v, want size-limit error", err)
	}
	if len(line.bytes) != 0 || string(line.tail) != "12345\n" || line.consumed != 6 || !line.complete {
		t.Fatalf("oversized line=%+v", line)
	}

	partial, err := readShipLine(bufio.NewReader(strings.NewReader("12345")), 4, nil)
	if !errors.Is(err, errShipRecordTooLarge) || partial.complete {
		t.Fatalf("partial oversized line=%+v err=%v", partial, err)
	}
}

func TestShipBoundsNewlineFreeSiblingScan(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	if err := os.WriteFile(inputPath, []byte(`{"record_type":"event","event_id":"a"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	siblingPath := inputPath + ".1700000000000000000"
	if err := os.WriteFile(siblingPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(siblingPath, 2*maxShipRecordBytes); err != nil {
		t.Fatal(err)
	}
	sibling, err := os.Open(siblingPath)
	if err != nil {
		t.Fatal(err)
	}
	defer sibling.Close()
	valid, err := isShipRecordFile(sibling)
	if err != nil || valid {
		t.Fatalf("isShipRecordFile = %v, %v; want false, nil", valid, err)
	}
	if offset, err := sibling.Seek(0, io.SeekCurrent); err != nil || offset > maxShipRecordBytes+1 {
		t.Fatalf("probe read %d bytes (err %v), want at most %d", offset, err, maxShipRecordBytes+1)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if candidates, err := retainedShipSegments(ctx, inputPath); !errors.Is(err, context.Canceled) || candidates != nil {
		t.Fatalf("retainedShipSegments after shutdown = %v, %v; want nil, context.Canceled", candidates, err)
	}
}

func TestShipLeavesPartialTrailingLine(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	complete := `{"record_type":"event","event_id":"c1"}` + "\n"
	partial := `{"record_type":"event","event_id":"c2"`
	appendRaw(t, inputPath, []byte(complete+partial))

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, io.Discard)
	if err != nil || cursor.checkpoint.Offset != int64(len(complete)) || sink.uniqueDelivered() != 1 {
		t.Fatalf("partial drain offset=%d delivered=%d err=%v", cursor.checkpoint.Offset, sink.uniqueDelivered(), err)
	}

	appendRaw(t, inputPath, []byte("}\n"))
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	want := int64(len(complete) + len(partial) + len("}\n"))
	if err != nil || cursor.checkpoint.Offset != want || sink.uniqueDelivered() != 2 {
		t.Fatalf("completed drain offset=%d/%d delivered=%d err=%v", cursor.checkpoint.Offset, want, sink.uniqueDelivered(), err)
	}
}

func TestShipUnstableRotatedSegmentDoesNotAdvance(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	writeSpool(t, inputPath, "old", 100)

	sink := newFlakySink()
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	cursor := newTestShipCursor()
	sink.healthy.Store(false)
	cursor, err := drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err == nil || cursor.checkpoint.Offset != 0 || cursor.checkpoint.FileID == "" {
		t.Fatalf("outage state offset=%d file_id=%q err=%v", cursor.checkpoint.Offset, cursor.checkpoint.FileID, err)
	}
	rotatedID := cursor.checkpoint.FileID
	if err := os.Rename(inputPath, inputPath+".1"); err != nil {
		t.Fatal(err)
	}
	writeSpool(t, inputPath, "new", 10)

	oldData, err := os.ReadFile(inputPath + ".1")
	if err != nil {
		t.Fatal(err)
	}
	keep := bytes.LastIndexByte(oldData[:4096-200], '\n') + 1
	kept := bytes.Count(oldData[:keep], []byte("\n"))
	late := []byte(`{"record_type":"event","event_id":"late-1"}` + "\n")
	reads := 0
	shipTestAfterRead = func(n int) {
		reads++
		if reads != 1 {
			return
		}
		if err := os.Truncate(inputPath+".1", int64(keep)); err != nil {
			t.Fatal(err)
		}
		appendRaw(t, inputPath+".1", late)
	}
	defer func() { shipTestAfterRead = nil }()

	sink.healthy.Store(true)
	attemptsBefore := sink.attempts.Load()
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if reads < 2 {
		t.Fatalf("test setup: batch took %d reads, want the paused two-read interleaving", reads)
	}
	shipTestAfterRead = nil
	if got := sink.attempts.Load() - attemptsBefore; got != 0 || cursor.checkpoint.Offset != 0 || cursor.checkpoint.FileID != rotatedID {
		t.Fatalf("unstable rotated read advanced: attempts=%d offset=%d file_id=%q want %q", got, cursor.checkpoint.Offset, cursor.checkpoint.FileID, rotatedID)
	}
	if cursor.rotationEOFID != "" || len(cursor.checkpoint.DrainedFileIDs) != 0 {
		t.Fatalf("unstable rotated read latched EOF: rotationEOFID=%q drained=%v", cursor.rotationEOFID, cursor.checkpoint.DrainedFileIDs)
	}
	for i := 0; i < 3; i++ {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatalf("recovery pass %d: %v", i+1, err)
		}
	}
	if got, want := sink.uniqueDelivered(), kept+1+10; got != want {
		t.Fatalf("delivered=%d, want %d (kept old + late + 10 new)", got, want)
	}
	var sawLate bool
	for _, line := range sink.deliveredLines() {
		if !json.Valid(line) {
			t.Fatalf("delivered invalid record %q", line)
		}
		if bytes.Equal(line, bytes.TrimSuffix(late, []byte("\n"))) {
			sawLate = true
		}
	}
	if !sawLate {
		t.Fatal("late record from the rotated segment not delivered intact")
	}
}

func TestShipPausedReaderDoesNotSkipMixedOversizedRecord(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")

	const bufSize = 4096
	full := []byte(`{"record_type":"event","event_id":"rolled-back","message":"` + strings.Repeat("a", 2*bufSize) + `"}` + "\n")
	prefix := full[:bufSize+300] // the hook got this far before ENOSPC
	oversized := []byte(`{"record_type":"event","event_id":"oversized","pad":"` + strings.Repeat("b", maxShipRecordBytes+1024) + `"}` + "\n")
	after := []byte(`{"record_type":"event","event_id":"after"}` + "\n")
	appendRaw(t, inputPath, prefix)

	reads := 0
	shipTestAfterRead = func(n int) {
		reads++
		if reads != 1 {
			return
		}
		if err := os.Truncate(inputPath, 0); err != nil {
			t.Fatal(err)
		}
		appendRaw(t, inputPath, oversized)
		appendRaw(t, inputPath, after)
	}
	defer func() { shipTestAfterRead = nil }()

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)

	var stderr bytes.Buffer
	cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if reads < 2 {
		t.Fatalf("test setup: batch took %d reads, want the paused two-read interleaving", reads)
	}
	shipTestAfterRead = nil
	if sink.attempts.Load() != 0 || cursor.checkpoint.Offset != 0 {
		t.Fatalf("unstable oversized read acknowledged: attempts=%d offset=%d", sink.attempts.Load(), cursor.checkpoint.Offset)
	}
	if !strings.Contains(stderr.String(), "changed at offset 0 while it was being read") {
		t.Fatalf("unstable read not logged, stderr=%q", stderr.String())
	}
	if strings.Contains(stderr.String(), "skipp") {
		t.Fatalf("oversized record skipped on an unstable read, stderr=%q", stderr.String())
	}
	stderr.Reset()
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if got := sink.uniqueDelivered(); got != 1 {
		t.Fatalf("delivered %d records, want 1 (the record after the skipped oversized one)", got)
	}
	for _, line := range sink.deliveredLines() {
		if !json.Valid(line) || bytes.Contains(line, []byte("rolled-back")) || bytes.Contains(line, []byte("oversized")) {
			t.Fatalf("delivered unexpected record %.120q", line)
		}
	}
	if want := int64(len(oversized) + len(after)); cursor.checkpoint.Offset != want {
		t.Fatalf("checkpoint offset=%d, want %d", cursor.checkpoint.Offset, want)
	}
}

func TestShipPausedReaderDoesNotMixRolledBackRecord(t *testing.T) {
	for name, successorPad := range map[string]int{"short": 700, "larger-than-guard": shipGuardBytes + 1024} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			inputPath := filepath.Join(dir, "records.ndjson")
			statePath := filepath.Join(dir, "records.ship-state")

			const bufSize = 4096
			const prefixLen = 300
			var pre []byte
			for i := 0; ; i++ {
				line := []byte(fmt.Sprintf(`{"record_type":"event","event_id":"pre-%03d","pad":"%s"}`+"\n", i, strings.Repeat("x", 40)))
				if len(pre)+len(line) > bufSize-prefixLen {
					break
				}
				pre = append(pre, line...)
			}
			full := []byte(`{"record_type":"event","event_id":"rolled-back","message":"` + strings.Repeat("a", 2*bufSize) + `"}` + "\n")
			prefix := full[:bufSize-len(pre)] // the hook got this far before ENOSPC
			successor := []byte(`{"record_type":"event","event_id":"successor","message":"` + strings.Repeat("b", successorPad) + `"}` + "\n")
			if forged := append(append([]byte{}, prefix...), successor[len(prefix):]...); !json.Valid(forged) {
				t.Fatalf("test setup: forged line is not valid JSON: %.120q", forged)
			}
			appendRaw(t, inputPath, pre)
			appendRaw(t, inputPath, prefix)

			reads := 0
			shipTestAfterRead = func(n int) {
				reads++
				if reads != 1 {
					return
				}
				if err := os.Truncate(inputPath, int64(len(pre))); err != nil {
					t.Fatal(err)
				}
				appendRaw(t, inputPath, successor)
			}
			defer func() { shipTestAfterRead = nil }()

			sink := newFlakySink()
			sink.healthy.Store(true)
			defer sink.srv.Close()
			factory := newSinkFactory(sink.srv.URL)

			var stderr bytes.Buffer
			cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, &stderr)
			if err != nil {
				t.Fatal(err)
			}
			if reads < 2 {
				t.Fatalf("test setup: batch took %d reads, want the paused two-read interleaving", reads)
			}
			shipTestAfterRead = nil
			if sink.attempts.Load() != 0 || cursor.checkpoint.Offset != 0 {
				t.Fatalf("unstable read delivered: attempts=%d offset=%d", sink.attempts.Load(), cursor.checkpoint.Offset)
			}
			if !strings.Contains(stderr.String(), "changed at offset 0 while it was being read") {
				t.Fatalf("unstable read not logged, stderr=%q", stderr.String())
			}
			cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			wantRecords := bytes.Count(pre, []byte("\n")) + 1
			if got := sink.uniqueDelivered(); got != wantRecords {
				t.Fatalf("delivered %d records, want %d (prefill + successor)", got, wantRecords)
			}
			var sawSuccessor bool
			for _, line := range sink.deliveredLines() {
				if !json.Valid(line) {
					t.Fatalf("delivered invalid record %q", line)
				}
				if bytes.Contains(line, []byte("rolled-back")) {
					t.Fatalf("delivered bytes of the rolled-back record: %.120q", line)
				}
				if bytes.Equal(line, bytes.TrimSuffix(successor, []byte("\n"))) {
					sawSuccessor = true
				}
			}
			if !sawSuccessor {
				t.Fatalf("successor record not delivered intact")
			}
			if want := int64(len(pre) + len(successor)); cursor.checkpoint.Offset != want {
				t.Fatalf("checkpoint offset=%d, want %d", cursor.checkpoint.Offset, want)
			}
		})
	}
}

func TestShipCheckpointFailsSafe(t *testing.T) {
	dir := t.TempDir()
	bad := map[string]*string{
		"missing":  nil,
		"empty":    stringPtr(""),
		"garbage":  stringPtr("not-json"),
		"old":      stringPtr("42\n"),
		"negative": stringPtr(`{"version":1,"offset":-1,"destination_sha256":"test-destination"}`),
	}
	for name, content := range bad {
		path := filepath.Join(dir, name)
		if content != nil {
			if err := os.WriteFile(path, []byte(*content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cursor, err := readShipCursor(path, testShipDestination)
		if err != nil || cursor.checkpoint.Offset != 0 {
			t.Errorf("%s: offset=%d err=%v, want safe replay", name, cursor.checkpoint.Offset, err)
		}
		if name == "missing" && cursor.resetReason != "" {
			t.Errorf("%s: unexpected reset warning %q", name, cursor.resetReason)
		}
		if name != "missing" && cursor.resetReason == "" {
			t.Errorf("%s: missing reset warning", name)
		}
	}

	goodPath := filepath.Join(dir, "good")
	cp := newShipCheckpoint(testShipDestination, "file-1", 4, []byte("x\n"))
	if err := writeShipCheckpoint(goodPath, cp); err != nil {
		t.Fatal(err)
	}
	good, err := readShipCursor(goodPath, testShipDestination)
	if err != nil || good.checkpoint.Offset != 4 {
		t.Fatalf("good state offset=%d err=%v", good.checkpoint.Offset, err)
	}
	if good.resetReason != "" {
		t.Fatalf("good state reset warning = %q", good.resetReason)
	}
	changed, err := readShipCursor(goodPath, "new-destination")
	if err != nil || changed.checkpoint.Offset != 0 {
		t.Fatalf("changed destination offset=%d err=%v, want replay", changed.checkpoint.Offset, err)
	}
	if changed.resetReason == "" {
		t.Fatal("changed destination should explain replay")
	}
}

func stringPtr(s string) *string { return &s }

func TestShipRetriesStateWriteBeforeMoreDelivery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	size := writeSpool(t, inputPath, "state", 1)
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)
	f, err := openShipInput(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	fileID, err := shipFileIdentity(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	cursor := shipCursor{checkpoint: newPendingShipCheckpoint(testShipDestination, fileID, pending)}
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err == nil || !cursor.pending || cursor.checkpoint.Offset != size || sink.uniqueDelivered() != 1 {
		t.Fatalf("failed state write: offset=%d pending=%v delivered=%d err=%v", cursor.checkpoint.Offset, cursor.pending, sink.uniqueDelivered(), err)
	}
	before := sink.attempts.Load()
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
	if err != nil || cursor.pending || cursor.checkpoint.Offset != size {
		t.Fatalf("state recovery: offset=%d pending=%v err=%v", cursor.checkpoint.Offset, cursor.pending, err)
	}
	if sink.attempts.Load() != before {
		t.Fatal("state recovery re-delivered an already acknowledged batch")
	}
	restored, err := readShipCursor(statePath, testShipDestination)
	if err != nil || restored.checkpoint.Offset != size {
		t.Fatalf("restored offset=%d/%d err=%v", restored.checkpoint.Offset, size, err)
	}
}

func TestShipDrainHonorsCancelledContext(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	writeSpool(t, inputPath, "cancel", 10)
	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, newSinkFactory(sink.srv.URL), io.Discard)
	if err != nil || cursor.checkpoint.Offset != 0 || sink.uniqueDelivered() != 0 {
		t.Fatalf("cancelled drain offset=%d delivered=%d err=%v", cursor.checkpoint.Offset, sink.uniqueDelivered(), err)
	}
}

func TestShipDrainsImmediatelyOnStart(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := filepath.Join(dir, "records.ship-state")
	writeSpool(t, inputPath, "start", 5)
	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- runShipLoop(ctx, shipRun{inputPath: inputPath, statePath: statePath, destination: testShipDestination, poll: time.Hour, maxBatchBytes: maxShipBatchBytes, factory: newSinkFactory(sink.srv.URL), stderr: io.Discard})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for sink.uniqueDelivered() != 5 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("delivered %d before first poll, want 5", sink.uniqueDelivered())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("runShipLoop returned %d", code)
	}
}

func TestShipRejectsInvalidCLI(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing input", []string{"--http-url", "https://example.com"}, "--input-file is required"},
		{"missing URL", []string{"--input-file", "records.ndjson"}, "--http-url is required"},
		{"zero poll", []string{"--input-file", "records.ndjson", "--http-url", "https://example.com", "--poll", "0"}, "--poll must be a positive"},
		{"same state", []string{"--input-file", "records.ndjson", "--state-file", "./records.ndjson", "--http-url", "https://example.com"}, "must differ from --input-file"},
		{"input is lock", []string{"--input-file", "records.ship-state.lock", "--state-file", "records.ship-state", "--http-url", "https://example.com"}, "must differ from --input-file"},
		{"zero timeout", []string{"--input-file", "records.ndjson", "--http-url", "https://example.com", "--http-timeout", "0"}, "--http-timeout must be a positive"},
		{"signature header without hmac", []string{"--input-file", "records.ndjson", "--http-url", "https://example.com", "--http-sig-header", "X-Sig"}, "--http-sig-header requires --http-auth hmac-sha256"},
		{"timestamp header without hmac", []string{"--input-file", "records.ndjson", "--http-url", "https://example.com", "--http-timestamp-header", "X-Time"}, "--http-timestamp-header requires --http-auth hmac-sha256"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := runShip(tt.args, io.Discard, &stderr); code != 2 {
				t.Fatalf("exit=%d stderr=%q", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("stderr=%q, want %q", stderr.String(), tt.want)
			}
		})
	}
}

func TestShipStateLockRejectsSecondProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.ship-state.lock")
	first, err := acquireShipLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := acquireShipLock(path)
	if err == nil {
		_ = second.Close()
		t.Fatal("second lock unexpectedly succeeded")
	}
}

func TestShipRetryDelayBacksOffAndCaps(t *testing.T) {
	base := 2 * time.Second
	tests := []struct {
		failures int
		min      time.Duration
		max      time.Duration
	}{
		{1, 1800 * time.Millisecond, 2200 * time.Millisecond},
		{2, 3600 * time.Millisecond, 4400 * time.Millisecond},
		{10, 54 * time.Second, 66 * time.Second},
	}
	for _, tt := range tests {
		got := shipRetryDelay(base, tt.failures)
		if got < tt.min || got > tt.max {
			t.Errorf("failures=%d delay=%s, want %s..%s", tt.failures, got, tt.min, tt.max)
		}
	}
}
