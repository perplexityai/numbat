//go:build unix

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		"collect zero keep":         {[]string{"collect", "--output", "file", "--output-file", records, "--output-file-max-bytes", "10", "--output-file-keep", "0"}, 2, "collect: --output-file-keep must be at least 1, got 0"},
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
	args = append(args, "--output-file-max-bytes", "1", "--output-file-keep", "2")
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
