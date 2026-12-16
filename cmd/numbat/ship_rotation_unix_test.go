//go:build unix

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perplexityai/numbat/internal/output"
)

func rotatingTestSink(t *testing.T, path string, maxBytes int64) output.Sink {
	t.Helper()
	sink, err := buildSink(sinkConfig{
		modes:        []string{outputModeFile},
		defaultMode:  outputModeStdout,
		file:         path,
		appendFile:   true,
		fileMaxBytes: maxBytes,
		fileKeep:     1000,
		rotationLog:  io.Discard,
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	return sink
}

// ship must deliver every record exactly once and in write order when two
// rotating writers share the input, whether it drains between rotations or
// after an outage that leaves several segments behind.
func TestShipDeliversRotatedOutputInOrder(t *testing.T) {
	for name, drainEvery := range map[string]int{"draining between writes": 7, "after an outage": 0} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			inputPath := filepath.Join(dir, "records.ndjson")
			statePath := inputPath + ".ship-state"
			writers := []output.Sink{rotatingTestSink(t, inputPath, 400), rotatingTestSink(t, inputPath, 400)}
			sink := newFlakySink()
			defer sink.srv.Close()
			sink.healthy.Store(true)
			factory := newSinkFactory(sink.srv.URL)
			cursor := newTestShipCursor()
			drain := func() {
				t.Helper()
				var err error
				if cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard); err != nil {
					t.Fatal(err)
				}
			}

			const records = 120
			var want []string
			for i := range records {
				line := fmt.Sprintf(`{"record_type":"event","event_id":"r-%03d"}`, i)
				want = append(want, line)
				if _, err := writers[i%2].Write([]byte(line + "\n")); err != nil {
					t.Fatal(err)
				}
				if drainEvery > 0 && i%drainEvery == 0 {
					drain()
				}
			}
			segments, err := filepath.Glob(inputPath + ".*")
			if err != nil {
				t.Fatal(err)
			}
			if len(segments) < 5 {
				t.Fatalf("segments = %v, want several rotations", segments)
			}
			for pass := 0; pass < 4*len(segments)+4 && sink.uniqueDelivered() < records; pass++ {
				drain()
			}
			var got []string
			for _, line := range sink.deliveredLines() {
				got = append(got, string(line))
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("delivered %d records, want %d in write order:\ngot  %v\nwant %v", len(got), len(want), got, want)
			}
		})
	}
}

func TestOutputFileRotationDefaultLeavesFileWhole(t *testing.T) {
	args, records := listenArgs(t)
	for range 3 {
		if code := run(args, strings.NewReader(listenDenyPayload), io.Discard, io.Discard); code != 0 {
			t.Fatalf("exit = %d", code)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(records))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if name := entry.Name(); strings.HasPrefix(name, filepath.Base(records)+".") {
			t.Errorf("unexpected rotation %s with --output-file-max-bytes unset", name)
		}
	}
	if got := len(readHookRecords(t, records)); got < 3 {
		t.Errorf("records = %d, want every invocation's records in one file", got)
	}
}

func TestOutputFileRotationFlags(t *testing.T) {
	hookArgs, records := listenArgs(t)
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"collect keep without file": {[]string{"collect", "--output-file-keep", "2"}, 2, "collect: --output-file-keep is only valid when --output includes file"},
		"collect negative size":     {[]string{"collect", "--output", "file", "--output-file", records, "--output-file-max-bytes", "-1"}, 2, "collect: --output-file-max-bytes must be non-negative, got -1"},
		"collect zero keep":         {[]string{"collect", "--output", "file", "--output-file", records, "--output-file-max-bytes", "10", "--output-file-keep", "0"}, 2, "collect: --output-file-keep must be between 1 and 1024, got 0"},
		"collect keep over limit":   {[]string{"collect", "--output", "file", "--output-file", records, "--output-file-max-bytes", "10", "--output-file-keep", "1025"}, 2, "collect: --output-file-keep must be between 1 and 1024, got 1025"},
		"hook negative size":        {append(append([]string(nil), hookArgs...), "--output-file-max-bytes", "-1"), 0, "hook: --output-file-max-bytes must be non-negative"},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(tc.args, strings.NewReader(listenAllowPayload), &out, &errb); code != tc.code {
				t.Errorf("exit = %d, want %d; stderr=%q", code, tc.code, errb.String())
			}
			if !strings.HasPrefix(errb.String(), tc.want+"\n") {
				t.Errorf("stderr = %q, want prefix %q", errb.String(), tc.want)
			}
		})
	}
}

func TestHookOutputFileRotates(t *testing.T) {
	args, records := listenArgs(t)
	args = append(args, "--enforce=false", "--output-file-max-bytes", "1", "--output-file-keep", "2")
	var errb bytes.Buffer
	for range 4 {
		if code := run(args, strings.NewReader(listenDenyPayload), io.Discard, &errb); code != 0 {
			t.Fatalf("exit = %d; stderr=%q", code, errb.String())
		}
	}
	segments, err := filepath.Glob(records + ".*")
	if err != nil {
		t.Fatal(err)
	}
	if len(segments) != 2 {
		t.Errorf("segments = %v, want the newest 2", segments)
	}
	lines := strings.Split(strings.TrimSuffix(errb.String(), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("stderr = %q, want a line per deleted segment", errb.String())
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "file sink: removed rotated file "+records+".") {
			t.Errorf("stderr line = %q", line)
		}
	}
}

// readRetainedRecords returns the records still on disk for inputPath, oldest
// rotated segment first and the active file last.
func readRetainedRecords(t *testing.T, inputPath string) []string {
	t.Helper()
	segments, err := filepath.Glob(inputPath + ".*")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, segment := range segments {
		if suffix := strings.TrimPrefix(segment, inputPath+"."); strings.Trim(suffix, "0123456789") == "" {
			paths = append(paths, segment)
		}
	}
	sort.Strings(paths)
	var lines []string
	for _, path := range append(paths, inputPath) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.SplitSeq(strings.TrimSuffix(string(b), "\n"), "\n") {
			if line != "" {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

// When writers rotate and prune past ship during a delivery outage, ship must
// resume at the oldest surviving segment once the sink recovers, deliver every
// surviving record once and in order, and keep following new records. The new
// active file usually reuses the inode of the segment pruned just before it,
// so a checkpoint that names a file only by identity must not match it.
func TestShipResumesOldestSurvivorAfterPrunePastCheckpoint(t *testing.T) {
	for name, drainDuringOutage := range map[string]bool{"ship polling during the outage": true, "ship idle during the outage": false} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			inputPath := filepath.Join(dir, "records.ndjson")
			statePath := inputPath + ".ship-state"
			const keep = 4
			newWriter := func() output.Sink {
				sink, err := buildSink(sinkConfig{
					modes: []string{outputModeFile}, defaultMode: outputModeStdout, file: inputPath,
					appendFile: true, fileMaxBytes: 400, fileKeep: keep, rotationLog: io.Discard,
				}, io.Discard)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = sink.Close() })
				return sink
			}
			writers := []output.Sink{newWriter(), newWriter()}
			sink := newFlakySink()
			defer sink.srv.Close()
			sink.healthy.Store(true)
			factory := newSinkFactory(sink.srv.URL)
			cursor := newTestShipCursor()
			drain := func() error {
				var err error
				cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
				return err
			}
			next := 0
			write := func(n int) {
				t.Helper()
				for range n {
					line := fmt.Sprintf(`{"record_type":"event","event_id":"r-%04d"}`, next)
					if _, err := writers[next%2].Write([]byte(line + "\n")); err != nil {
						t.Fatal(err)
					}
					next++
				}
			}
			drainUntil := func(want int) {
				t.Helper()
				for pass := 0; pass < 64 && len(sink.deliveredLines()) < want; pass++ {
					if err := drain(); err != nil {
						t.Fatal(err)
					}
				}
				// Extra passes catch replays past the expected count.
				for range 4 {
					if err := drain(); err != nil {
						t.Fatal(err)
					}
				}
			}

			// Catch up completely: the last write rotates, so ship ends on an
			// empty active file at offset 0.
			write(20)
			for info, err := os.Stat(inputPath); err != nil || info.Size() > 0; info, err = os.Stat(inputPath) {
				write(1)
			}
			drainUntil(next)
			if got := len(sink.deliveredLines()); got != next {
				t.Fatalf("before the outage delivered %d records, want %d", got, next)
			}
			delivered := len(sink.deliveredLines())

			// Outage: enough rotations to prune every segment ship has seen.
			sink.healthy.Store(false)
			for range 6 * keep {
				write(5)
				if drainDuringOutage {
					_ = drain()
				}
			}
			survivors := readRetainedRecords(t, inputPath)
			// Restart ship from its persisted state as the sink recovers.
			var err error
			if cursor, err = readShipCursor(statePath, testShipDestination); err != nil {
				t.Fatal(err)
			}
			sink.healthy.Store(true)
			drainUntil(delivered + len(survivors))
			var got []string
			for _, line := range sink.deliveredLines()[delivered:] {
				got = append(got, string(line))
			}
			if strings.Join(got, "\n") != strings.Join(survivors, "\n") {
				t.Fatalf("after recovery delivered %d records, want the %d survivors in order:\ngot  %v\nwant %v", len(got), len(survivors), got, survivors)
			}

			// ship keeps following the active file afterwards.
			before := len(sink.deliveredLines())
			start := next
			write(3)
			drainUntil(before + 3)
			var tail []string
			for _, line := range sink.deliveredLines()[before:] {
				tail = append(tail, string(line))
			}
			var wantTail []string
			for i := start; i < next; i++ {
				wantTail = append(wantTail, fmt.Sprintf(`{"record_type":"event","event_id":"r-%04d"}`, i))
			}
			if strings.Join(tail, "\n") != strings.Join(wantTail, "\n") {
				t.Fatalf("after catching up delivered %v, want %v", tail, wantTail)
			}
		})
	}
}

// An empty passed-segment list must survive a restart: it still guards an
// offset-0 checkpoint, unlike state written before the list existed.
func TestShipStateKeepsEmptyPassedSegments(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "records.ndjson.ship-state")
	cp := newShipCheckpoint(testShipDestination, "fe:1", 0, nil)
	cp.PassedFileIDs = []string{}
	if err := writeShipCheckpoint(statePath, cp); err != nil {
		t.Fatal(err)
	}
	cursor, err := readShipCursor(statePath, testShipDestination)
	if err != nil {
		t.Fatal(err)
	}
	if cursor.resetReason != "" || cursor.checkpoint.PassedFileIDs == nil {
		t.Fatalf("reloaded checkpoint = %+v (reset %q), want an empty passed list", cursor.checkpoint, cursor.resetReason)
	}
}

// A shutdown signal must not strand records written since the last poll:
// ship drains the rotated backlog and the active file before it exits, and a
// restart sends nothing again.
func TestShipDrainsBeforeExitOnShutdown(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	writer := rotatingTestSink(t, inputPath, 400)
	var want []string
	for i := range 40 {
		line := fmt.Sprintf(`{"record_type":"event","event_id":"s-%03d"}`, i)
		want = append(want, line)
		if _, err := writer.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if segments, err := filepath.Glob(inputPath + ".*[0-9]"); err != nil || len(segments) < 2 {
		t.Fatalf("segments = %v (%v), want several rotations", segments, err)
	}
	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for run := range 2 {
		if code := runShipLoop(ctx, shipRun{inputPath: inputPath, statePath: statePath, destination: testShipDestination, poll: time.Hour, maxBatchBytes: maxShipBatchBytes, factory: newSinkFactory(sink.srv.URL), stderr: io.Discard}); code != 0 {
			t.Fatalf("run %d: runShipLoop returned %d", run, code)
		}
		var got []string
		for _, line := range sink.deliveredLines() {
			got = append(got, string(line))
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("run %d: delivered %d records before exit, want all %d once in write order:\ngot  %v", run, len(got), len(want), got)
		}
	}
}

// The final drain is bounded: a request that hangs past the deadline is
// canceled, finishShip returns only after its pass stopped, and nothing is
// checkpointed or logged after it returns.
func TestShipFinalDrainStopsAtDeadline(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	writeSpool(t, inputPath, "late", 3)
	release := make(chan struct{})
	canceled := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-release:
		case <-r.Context().Done():
			canceled <- struct{}{}
		}
	}))
	defer srv.Close()
	signaled, signal := context.WithCancel(t.Context())
	signal()
	shutdown, cancel := shipShutdownContext(signaled, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	var stderr bytes.Buffer
	if code := finishShip(shutdown, shipRun{inputPath: inputPath, statePath: statePath, maxBatchBytes: maxShipBatchBytes, factory: newSinkFactory(srv.URL), stderr: &stderr}, newTestShipCursor()); code != 0 {
		t.Fatalf("finishShip returned %d", code)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("finishShip took %s, want it to stop at the deadline", elapsed)
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("the in-flight request was not canceled at the deadline")
	}
	logged := stderr.String()
	if !strings.Contains(logged, "final drain stopped at the shutdown deadline 100ms after the signal") {
		t.Fatalf("stderr = %q, want the deadline reported", logged)
	}
	before, err := os.ReadFile(statePath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	close(release)
	time.Sleep(200 * time.Millisecond)
	after, err := os.ReadFile(statePath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("state changed after finishShip returned:\nbefore %s\nafter  %s", before, after)
	}
	if cursor, err := readShipCursor(statePath, testShipDestination); err == nil && cursor.checkpoint.Offset != 0 {
		t.Fatalf("checkpoint offset = %d after the deadline, want the hung batch unacknowledged", cursor.checkpoint.Offset)
	}
	if stderr.String() != logged {
		t.Fatalf("stderr written after finishShip returned: %q", strings.TrimPrefix(stderr.String(), logged))
	}
}

// A request in flight at the shutdown signal shares the final drain's single
// deadline instead of running to --http-timeout before a fresh budget starts.
func TestShipShutdownSharesOneDeadline(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"
	writeSpool(t, inputPath, "stalled", 3)
	started := make(chan struct{}, 8)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, signal := context.WithCancel(t.Context())
	defer signal()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runShipLoop(ctx, shipRun{inputPath: inputPath, statePath: statePath, destination: testShipDestination, poll: time.Hour, maxBatchBytes: maxShipBatchBytes, factory: newSinkFactory(srv.URL), stderr: &stderr, finalDrainTimeout: 300 * time.Millisecond})
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no request reached the endpoint")
	}
	start := time.Now()
	signal()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runShipLoop returned %d", code)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("runShipLoop still running 4s after the signal; the 5s --http-timeout is not bounded by the shutdown deadline")
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("shutdown took %s, want about the 300ms deadline", elapsed)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("requests = %d, want the in-flight request kept, not resent", got)
	}
	if !strings.Contains(stderr.String(), "final drain stopped at the shutdown deadline 300ms after the signal") {
		t.Fatalf("stderr = %q, want the deadline reported", stderr.String())
	}
	if cursor, err := readShipCursor(statePath, testShipDestination); err == nil && cursor.checkpoint.Offset != 0 {
		t.Fatalf("checkpoint offset = %d, want the canceled batch unacknowledged", cursor.checkpoint.Offset)
	}
}

func TestShipDrainedFileIDsCapSurvivesRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "records.ndjson.ship-state")
	var drained []string
	for i := range maxShipDrainedFileIDs + 5 {
		drained = appendShipFileID(drained, fmt.Sprintf("seg-%04d", i), maxShipDrainedFileIDs)
	}
	if len(drained) != maxShipDrainedFileIDs {
		t.Fatalf("len(drained) = %d, want %d", len(drained), maxShipDrainedFileIDs)
	}
	if drained[0] != "seg-0005" || drained[len(drained)-1] != fmt.Sprintf("seg-%04d", maxShipDrainedFileIDs+4) {
		t.Fatalf("drained bounds = [%q .. %q], want newest %d entries", drained[0], drained[len(drained)-1], maxShipDrainedFileIDs)
	}
	cp := newShipCheckpoint(testShipDestination, "active-id", 0, nil)
	cp.DrainedFileIDs = drained
	if err := writeShipCheckpoint(statePath, cp); err != nil {
		t.Fatal(err)
	}
	cursor, err := readShipCursor(statePath, testShipDestination)
	if err != nil {
		t.Fatal(err)
	}
	if cursor.resetReason != "" {
		t.Fatalf("reloaded checkpoint reset: %s", cursor.resetReason)
	}
}

func TestShipDoesNotLoopWhenRetainedSegmentsExceedCap(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"

	const total = maxShipDrainedFileIDs + 1
	baseSeq := uint64(1700000000000000000)
	baseTime := time.Now().Add(-time.Hour)
	var lastFileID string
	var drained []string
	for i := range total {
		segPath := fmt.Sprintf("%s.%019d", inputPath, baseSeq+uint64(i))
		line := fmt.Sprintf(`{"record_type":"event","event_id":"seg-%04d"}`+"\n", i)
		if err := os.WriteFile(segPath, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := baseTime.Add(time.Duration(i) * time.Millisecond)
		if err := os.Chtimes(segPath, ts, ts); err != nil {
			t.Fatal(err)
		}
		if i == total-1 {
			f, err := openShipInput(segPath)
			if err != nil {
				t.Fatal(err)
			}
			lastFileID, err = shipFileIdentity(f)
			_ = f.Close()
			if err != nil {
				t.Fatal(err)
			}
		} else {
			f, err := openShipInput(segPath)
			if err != nil {
				t.Fatal(err)
			}
			id, err := shipDrainedFileID(f)
			_ = f.Close()
			if err != nil {
				t.Fatal(err)
			}
			drained = appendShipFileID(drained, id, maxShipDrainedFileIDs)
		}
	}
	activeLine := `{"record_type":"event","event_id":"active-0"}`
	if err := os.WriteFile(inputPath, []byte(activeLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)

	cp := newShipCheckpoint(testShipDestination, lastFileID, 0, nil)
	cp.DrainedFileIDs = drained
	cursor := shipCursor{checkpoint: cp}
	for range 4 {
		var err error
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
	}

	var got []string
	for line := range slices.Values(sink.deliveredLines()) {
		got = append(got, string(line))
	}
	want := []string{
		fmt.Sprintf(`{"record_type":"event","event_id":"seg-%04d"}`, total-1),
		activeLine,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("delivered %d records:\ngot  %v\nwant %v", len(got), got, want)
	}
}

func TestShipOrdersNativeRotationsBySuffixAcrossBackwardClockStep(t *testing.T) {
	for tc := range slices.Values([]struct {
		name     string
		startOnA bool
	}{
		{name: "from fresh state", startOnA: false},
		{name: "from earlier segment", startOnA: true},
	}) {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			inputPath := filepath.Join(dir, "records.ndjson")
			statePath := inputPath + ".ship-state"

			segA := fmt.Sprintf("%s.%019d", inputPath, uint64(1700000000000000000))
			segB := fmt.Sprintf("%s.%019d", inputPath, uint64(1700000000000000001))
			lineA := `{"record_type":"event","event_id":"seg-a"}`
			lineB := `{"record_type":"event","event_id":"seg-b"}`
			lineActive := `{"record_type":"event","event_id":"active-0"}`
			if err := os.WriteFile(segA, []byte(lineA+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(segB, []byte(lineB+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(inputPath, []byte(lineActive+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Truncate(time.Second)
			earlier := now.Add(-time.Hour)
			if err := os.Chtimes(segA, now, now); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(segB, earlier, earlier); err != nil {
				t.Fatal(err)
			}

			cursor := newTestShipCursor()
			if tc.startOnA {
				f, err := openShipInput(segA)
				if err != nil {
					t.Fatal(err)
				}
				idA, err := shipFileIdentity(f)
				_ = f.Close()
				if err != nil {
					t.Fatal(err)
				}
				cursor = shipCursor{checkpoint: newShipCheckpoint(testShipDestination, idA, 0, nil)}
			}

			sink := newFlakySink()
			sink.healthy.Store(true)
			defer sink.srv.Close()
			factory := newSinkFactory(sink.srv.URL)

			for range 8 {
				var err error
				cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
				if err != nil {
					t.Fatal(err)
				}
			}

			var got []string
			for line := range slices.Values(sink.deliveredLines()) {
				got = append(got, string(line))
			}
			want := []string{lineA, lineB, lineActive}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("delivered:\ngot  %v\nwant %v", got, want)
			}
		})
	}
}

func TestShipUnreadableSiblingDoesNotStallActiveFileAtOffsetZero(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores 0000 file permissions")
	}
	for tc := range slices.Values([]struct {
		name        string
		siblingName string
	}{
		{name: "unrelated same-prefix sibling", siblingName: "records.ndjson.unrelated"},
		{name: "unreadable native-named sibling while active matches checkpoint", siblingName: fmt.Sprintf("records.ndjson.%019d", uint64(1700000000000000099))},
	}) {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			inputPath := filepath.Join(dir, "records.ndjson")
			statePath := inputPath + ".ship-state"

			segPath := fmt.Sprintf("%s.%019d", inputPath, uint64(1700000000000000000))
			segLine := `{"record_type":"event","event_id":"rot-0"}`
			if err := os.WriteFile(segPath, []byte(segLine+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(inputPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}

			sink := newFlakySink()
			sink.healthy.Store(true)
			defer sink.srv.Close()
			factory := newSinkFactory(sink.srv.URL)

			cursor := newTestShipCursor()
			for range 4 {
				var err error
				cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
				if err != nil {
					t.Fatal(err)
				}
			}
			if cursor.checkpoint.Offset != 0 || cursor.checkpoint.PassedFileIDs == nil {
				t.Fatalf("checkpoint = %+v, want active file at offset 0 with PassedFileIDs set", cursor.checkpoint)
			}

			unreadable := filepath.Join(dir, tc.siblingName)
			if err := os.WriteFile(unreadable, []byte("not-records\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(unreadable, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

			activeLine := `{"record_type":"event","event_id":"active-0"}`
			if err := os.WriteFile(inputPath, []byte(activeLine+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			var err error
			cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
			if err != nil {
				t.Fatalf("drainAvailable stalled on unreadable sibling: %v", err)
			}

			var got []string
			for line := range slices.Values(sink.deliveredLines()) {
				got = append(got, string(line))
			}
			want := []string{segLine, activeLine}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("delivered:\ngot  %v\nwant %v", got, want)
			}
		})
	}
}

func TestShipUnreadableSiblingOnReplacedActiveFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores 0000 file permissions")
	}

	t.Run("unrelated blocker skips and delivers", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		inputPath := filepath.Join(dir, "records.ndjson")
		statePath := inputPath + ".ship-state"

		firstLine := `{"record_type":"event","event_id":"first-1"}`
		if err := os.WriteFile(inputPath, []byte(firstLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		sink := newFlakySink()
		sink.healthy.Store(true)
		defer sink.srv.Close()
		factory := newSinkFactory(sink.srv.URL)

		cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}

		if err := os.Rename(inputPath, filepath.Join(dir, "outside-prefix.ndjson")); err != nil {
			t.Fatal(err)
		}
		secondLine := `{"record_type":"event","event_id":"second-1"}`
		if err := os.WriteFile(inputPath, []byte(secondLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		blocker := filepath.Join(dir, "records.ndjson.blocker")
		if err := os.WriteFile(blocker, []byte("not-records\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blocker, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(blocker, 0o600) })

		if _, err := drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard); err != nil {
			t.Fatalf("drainAvailable stalled on unrelated unreadable sibling: %v", err)
		}

		var got []string
		for line := range slices.Values(sink.deliveredLines()) {
			got = append(got, string(line))
		}
		want := []string{firstLine, secondLine}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("delivered:\ngot  %v\nwant %v", got, want)
		}
	})

	t.Run("unreadable native segment pauses until readable", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		inputPath := filepath.Join(dir, "records.ndjson")
		statePath := inputPath + ".ship-state"

		firstLine := `{"record_type":"event","event_id":"first-1"}`
		if err := os.WriteFile(inputPath, []byte(firstLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		sink := newFlakySink()
		sink.healthy.Store(true)
		defer sink.srv.Close()
		factory := newSinkFactory(sink.srv.URL)

		cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}

		if err := os.Rename(inputPath, filepath.Join(dir, "outside-prefix.ndjson")); err != nil {
			t.Fatal(err)
		}
		nativeSeg := filepath.Join(dir, "records.ndjson.1700000000000000001")
		segLine := `{"record_type":"event","event_id":"native-seg-1"}`
		if err := os.WriteFile(nativeSeg, []byte(segLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(nativeSeg, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(nativeSeg, 0o600) })

		secondLine := `{"record_type":"event","event_id":"second-1"}`
		if err := os.WriteFile(inputPath, []byte(secondLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard); err == nil {
			t.Fatalf("expected error while native segment is unreadable, delivered %v", sink.deliveredLines())
		}
		if got := len(sink.deliveredLines()); got != 1 {
			t.Fatalf("delivered %d lines while native segment unreadable, want 1", got)
		}

		if err := os.Chmod(nativeSeg, 0o600); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			if cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard); err != nil {
				t.Fatal(err)
			}
		}

		var got []string
		for line := range slices.Values(sink.deliveredLines()) {
			got = append(got, string(line))
		}
		want := []string{firstLine, segLine, secondLine}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("delivered:\ngot  %v\nwant %v", got, want)
		}
	})

	t.Run("renamed checkpointed file unreadable pauses until readable", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		inputPath := filepath.Join(dir, "records.ndjson")
		statePath := inputPath + ".ship-state"

		firstLine := `{"record_type":"event","event_id":"first-1"}`
		if err := os.WriteFile(inputPath, []byte(firstLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		sink := newFlakySink()
		sink.healthy.Store(true)
		defer sink.srv.Close()
		factory := newSinkFactory(sink.srv.URL)

		cursor, err := drainAvailable(ctx, inputPath, statePath, newTestShipCursor(), maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}

		tailLine := `{"record_type":"event","event_id":"tail-1"}`
		f, err := os.OpenFile(inputPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(tailLine + "\n"); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		rotated := filepath.Join(dir, "records.ndjson.1")
		if err := os.Rename(inputPath, rotated); err != nil {
			t.Fatal(err)
		}
		chmodShipTestFile(t, rotated, 0o000)
		restoreShipTestFileMode(t, rotated)

		secondLine := `{"record_type":"event","event_id":"second-1"}`
		if err := os.WriteFile(inputPath, []byte(secondLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard); err == nil {
			t.Fatalf("expected error while renamed checkpointed file is unreadable, delivered %v", sink.deliveredLines())
		}
		if got := len(sink.deliveredLines()); got != 1 {
			t.Fatalf("delivered %d lines while renamed checkpointed file unreadable, want 1", got)
		}

		chmodShipTestFile(t, rotated, 0o600)
		for range 4 {
			if cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard); err != nil {
				t.Fatal(err)
			}
		}

		var got []string
		for line := range slices.Values(sink.deliveredLines()) {
			got = append(got, string(line))
		}
		want := []string{firstLine, tailLine, secondLine}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("delivered:\ngot  %v\nwant %v", got, want)
		}
	})
}

func chmodShipTestFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func restoreShipTestFileMode(t *testing.T, path string) {
	t.Helper()
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
}

func TestShipMixedFleetFarFuturePlantDoesNotSkip20DigitSegments(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"

	baseTime := time.Now().Truncate(time.Second).Add(-10 * time.Second)
	seg1 := filepath.Join(dir, "records.ndjson.1700000000000000001")
	seg2 := filepath.Join(dir, "records.ndjson.1700000000000000002")
	planted := filepath.Join(dir, "records.ndjson.9999999999999999999")
	line1 := `{"record_type":"event","event_id":"seg-1"}`
	line2 := `{"record_type":"event","event_id":"seg-2"}`

	for i, item := range []struct {
		path string
		line string
	}{
		{path: seg1, line: line1},
		{path: seg2, line: line2},
		{path: planted, line: line1},
	} {
		if err := os.WriteFile(item.path, []byte(item.line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := baseTime.Add(time.Duration(i) * time.Second)
		if err := os.Chtimes(item.path, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(inputPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)

	cursor := newTestShipCursor()
	plantedFile, err := openShipInput(planted)
	if err != nil {
		t.Fatal(err)
	}
	plantedID, err := shipFileIdentity(plantedFile)
	_ = plantedFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if cursor.rotationEOFID == plantedID {
			break
		}
	}
	if cursor.rotationEOFID != plantedID {
		t.Fatalf("did not reach EOF confirmation on planted segment: rotationEOFID=%q want %q", cursor.rotationEOFID, plantedID)
	}

	wantLater := []string{
		`{"record_type":"event","event_id":"seg-20-1"}`,
		`{"record_type":"event","event_id":"seg-20-2"}`,
		`{"record_type":"event","event_id":"seg-20-3"}`,
	}
	for i, line := range wantLater {
		p := fmt.Sprintf("%s.1000000000000000000%d", inputPath, i)
		if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := baseTime.Add(time.Duration(5+i) * time.Second)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	for range 12 {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
	}

	delivered := make(map[string]int)
	for line := range slices.Values(sink.deliveredLines()) {
		delivered[string(line)]++
	}
	for line := range slices.Values(append([]string{line1, line2}, wantLater...)) {
		if delivered[line] == 0 {
			t.Fatalf("missing record %s; delivered=%v", line, delivered)
		}
	}
}

func TestShipLowSuffixCopyDoesNotReplayDrainedBacklog(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "records.ndjson")
	statePath := inputPath + ".ship-state"

	var lines []string
	var firstSeg string
	for i := range 4 {
		p := fmt.Sprintf("%s.%019d", inputPath, uint64(1750000000000000000+i))
		if i == 0 {
			firstSeg = p
		}
		line := fmt.Sprintf(`{"record_type":"event","event_id":"backlog-%d"}`, i)
		lines = append(lines, line)
		if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(inputPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	sink := newFlakySink()
	sink.healthy.Store(true)
	defer sink.srv.Close()
	factory := newSinkFactory(sink.srv.URL)

	cursor := newTestShipCursor()
	for range 12 {
		var err error
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := len(sink.deliveredLines()); got != len(lines) {
		t.Fatalf("initial delivered = %d, want %d", got, len(lines))
	}
	if cursor.checkpoint.Offset != 0 || cursor.checkpoint.PassedFileIDs == nil {
		t.Fatalf("checkpoint = %+v, want active file at offset 0 with PassedFileIDs set", cursor.checkpoint)
	}

	data, err := os.ReadFile(firstSeg)
	if err != nil {
		t.Fatal(err)
	}
	planted := fmt.Sprintf("%s.%019d", inputPath, uint64(1700000000000000000))
	if err := os.WriteFile(planted, data, 0o600); err != nil {
		t.Fatal(err)
	}

	for range 8 {
		cursor, err = drainAvailable(ctx, inputPath, statePath, cursor, maxShipBatchBytes, factory, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
	}

	var got []string
	for line := range slices.Values(sink.deliveredLines()) {
		got = append(got, string(line))
	}
	want := append(append([]string(nil), lines...), lines[0])
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("delivered:\ngot  %v\nwant %v", got, want)
	}
}
