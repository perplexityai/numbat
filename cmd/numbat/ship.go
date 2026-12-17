package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/perplexityai/numbat/internal/output"
)

const (
	defaultShipPoll              = 2 * time.Second
	defaultShipFinalDrainTimeout = 20 * time.Second
	maxShipRetryDelay            = time.Minute
	maxShipBatchBytes            = 4 << 20
	maxShipRecordBytes           = 64 << 20
	shipHTTPBufferBytes          = maxShipBatchBytes + maxShipRecordBytes
	shipStateVersion             = 1
	shipGuardBytes               = 4 << 10
	// maxShipDrainedFileIDs bounds each list of segment IDs kept in state.
	maxShipDrainedFileIDs = 1024
)

// errShipRecordTooLarge is a sentinel (distinct from a fatal read error) for an
// NDJSON record larger than maxShipRecordBytes.
var errShipRecordTooLarge = errors.New("NDJSON record exceeds size limit")

type shipCheckpoint struct {
	Version           int      `json:"version"`
	Offset            int64    `json:"offset"`
	FileID            string   `json:"file_id,omitempty"`
	GuardOffset       int64    `json:"guard_offset,omitempty"`
	GuardBytes        int      `json:"guard_bytes,omitempty"`
	GuardSHA256       string   `json:"guard_sha256,omitempty"`
	DestinationSHA256 string   `json:"destination_sha256"`
	DrainedFileIDs    []string `json:"drained_file_ids,omitempty"`
	// PassedFileIDs lists the retained segments ordered before an offset-0
	// checkpoint without a content guard. Such a checkpoint names its file only
	// by identity, which a newer file can reuse once that file is rotated and
	// pruned; a segment outside this list shows the file has rotated. An
	// empty list is kept (omitzero) so it stays distinct from state written
	// before this field existed.
	PassedFileIDs []string `json:"passed_file_ids,omitzero"`
}

// shipCursor retains an acknowledged offset in memory when persisting the
// checkpoint fails. The next pass retries the checkpoint before sending more.
type shipCursor struct {
	checkpoint        shipCheckpoint
	pending           bool
	resetReason       string
	rotationEOFID     string
	rotationEOFOffset int64
	unstableRuns      int
	maxFileIDs        int
}

func (c shipCursor) fileIDLimit() int {
	if c.maxFileIDs > 0 {
		return c.maxFileIDs
	}
	return maxShipDrainedFileIDs
}

type shipRead struct {
	blob             []byte
	n                int64
	fileID           string
	drainedID        string
	activeFileID     string
	modTime          time.Time
	nativeSeq        uint64
	hasNative        bool
	rotated          bool
	reset            bool
	skippedOversized bool
	guard            []byte
	unstable         bool
}

type shipSource struct {
	file         *os.File
	fileID       string
	activeFileID string
	rotated      bool
	reset        bool
}

type shipSinkFactory func(context.Context) (output.Sink, error)

func runShip(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ship", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input-file", "", "append-only NDJSON file to ship (required)")
	statePath := fs.String("state-file", "", "delivery checkpoint (default <input-file>.ship-state)")
	poll := fs.Duration("poll", defaultShipPoll, "interval between input-file polls")
	maxBatchBytes := fs.Int64("max-batch-bytes", maxShipBatchBytes, "maximum uncompressed bytes per batch (1..4194304; larger single records are attempted alone)")
	httpURL := fs.String("http-url", "", "ingest URL (required)")
	httpTimeout := fs.Duration("http-timeout", 30*time.Second, "HTTP request timeout")
	httpAuth := fs.String("http-auth", output.AuthNone, "HTTP delivery auth: none|bearer|hmac-sha256")
	httpSigHeader := fs.String("http-sig-header", output.DefaultHMACHeader, "header carrying the hmac-sha256 signature")
	httpTSHeader := fs.String("http-timestamp-header", output.DefaultTimestampHeader, "header carrying the signed timestamp")
	httpAllowInsecure := fs.Bool("http-allow-insecure", false, "allow plain http to non-loopback hosts")
	httpGzip := fs.Bool("http-gzip", false, "gzip the HTTP POST body")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: numbat ship --input-file PATH --http-url URL [--state-file PATH] [--poll DUR] [HTTP options]")
		fmt.Fprintln(stderr, "\nTails an append-only numbat NDJSON file to an HTTP endpoint with a durable")
		fmt.Fprintln(stderr, "checkpoint. Retained records up to 64 MiB are delivered at least once while the")
		fmt.Fprintln(stderr, "input and rotated files remain available. Receivers must tolerate duplicates.")
		fmt.Fprintln(stderr, "Records larger than 64 MiB or individually rejected with HTTP 413 are logged,\nretained in the input file, and skipped from HTTP delivery.")
		printHTTPAuthEnvHelp(stderr, false)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "ship: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return 2
	}
	if strings.TrimSpace(*inputPath) == "" {
		fmt.Fprintln(stderr, "ship: --input-file is required")
		fs.Usage()
		return 2
	}
	if strings.TrimSpace(*httpURL) == "" {
		fmt.Fprintln(stderr, "ship: --http-url is required")
		fs.Usage()
		return 2
	}
	if *poll <= 0 {
		fmt.Fprintf(stderr, "ship: --poll must be a positive duration, got %s\n", *poll)
		fs.Usage()
		return 2
	}
	// Keep batch reads within the existing HTTP buffer and checkpoint guard bounds.
	if *maxBatchBytes <= 0 || *maxBatchBytes > maxShipBatchBytes {
		fmt.Fprintf(stderr, "ship: --max-batch-bytes must be between 1 and %d, got %d\n", maxShipBatchBytes, *maxBatchBytes)
		return 2
	}
	if *statePath == "" {
		*statePath = *inputPath + ".ship-state"
	}
	if sameShipPath(*inputPath, *statePath) || sameShipPath(*inputPath, *statePath+".lock") {
		fmt.Fprintln(stderr, "ship: --state-file and its lock must differ from --input-file")
		fs.Usage()
		return 2
	}
	var httpFlagsSet []string
	fs.Visit(func(f *flag.Flag) {
		if httpOnlyFlags[f.Name] {
			httpFlagsSet = append(httpFlagsSet, f.Name)
		}
	})

	// The input batch is already assembled, so let Close perform the only POST.
	// A line needs at least one byte, making this threshold unreachable here.
	sinkCfg := sinkConfig{
		modes:         []string{outputModeHTTP},
		defaultMode:   outputModeHTTP,
		httpURL:       *httpURL,
		httpBatch:     maxShipBatchBytes + 1,
		httpMaxBuffer: shipHTTPBufferBytes,
		httpTimeout:   *httpTimeout,
		httpAuth:      *httpAuth,
		httpSigHeader: *httpSigHeader,
		httpTSHeader:  *httpTSHeader,
		allowInsecure: *httpAllowInsecure,
		gzip:          *httpGzip,
		httpFlagsSet:  httpFlagsSet,
	}
	factory := func(ctx context.Context) (output.Sink, error) {
		cfg := sinkCfg
		cfg.httpClient = shipHTTPClient(ctx, cfg.httpTimeout)
		return buildSink(cfg, stdout)
	}
	if s, err := buildSink(sinkCfg, stdout); err != nil {
		fmt.Fprintf(stderr, "ship: %v\n", err)
		fs.Usage()
		return 2
	} else {
		_ = s.Close()
	}

	if err := os.MkdirAll(filepath.Dir(*statePath), 0o700); err != nil {
		fmt.Fprintf(stderr, "ship: create state directory: %v\n", err)
		return 1
	}
	lock, err := acquireShipLock(*statePath + ".lock")
	if err != nil {
		fmt.Fprintf(stderr, "ship: acquire state lock: %v\n", err)
		return 1
	}
	defer lock.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// A second signal during the final drain terminates the process.
	context.AfterFunc(ctx, stop)
	fmt.Fprintf(stderr, "numbat ship: shipping %s to the configured HTTP endpoint (Ctrl-C to stop)\n", *inputPath)
	return runShipLoop(ctx, shipRun{
		inputPath:     *inputPath,
		statePath:     *statePath,
		destination:   shipDestinationID(*httpURL),
		poll:          *poll,
		maxBatchBytes: *maxBatchBytes,
		factory:       factory,
		stderr:        stderr,
	})
}

type shipRun struct {
	inputPath         string
	statePath         string
	destination       string
	poll              time.Duration
	maxBatchBytes     int64
	factory           shipSinkFactory
	stderr            io.Writer
	finalDrainTimeout time.Duration
}

func (r shipRun) shutdownTimeout() time.Duration {
	if r.finalDrainTimeout > 0 {
		return r.finalDrainTimeout
	}
	return defaultShipFinalDrainTimeout
}

type shipTransport func(*http.Request) (*http.Response, error)

func (t shipTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t(r)
}

type shipResponseBody struct {
	io.ReadCloser
	release func()
}

func (b shipResponseBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

func shipHTTPClient(ctx context.Context, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: shipTransport(func(r *http.Request) (*http.Response, error) {
		requestCtx, cancel := context.WithCancel(r.Context())
		stopCancelOnShutdown := context.AfterFunc(ctx, cancel)
		release := func() {
			stopCancelOnShutdown()
			cancel()
		}
		resp, err := http.DefaultTransport.RoundTrip(r.WithContext(requestCtx))
		if err != nil {
			release()
			return nil, err
		}
		resp.Body = shipResponseBody{ReadCloser: resp.Body, release: release}
		return resp, nil
	})}
}

func runShipLoop(ctx context.Context, run shipRun) int {
	stderr := run.stderr
	cursor, err := readShipCursor(run.statePath, run.destination)
	if err != nil {
		fmt.Fprintf(stderr, "ship: read state %s: %v\n", run.statePath, err)
		return 1
	}
	if cursor.resetReason != "" {
		fmt.Fprintf(stderr, "ship: %s; replaying retained records\n", cursor.resetReason)
		cursor.resetReason = ""
	}
	shutdown, cancel := shipShutdownContext(ctx, run.shutdownTimeout())
	defer cancel()
	requests := func(context.Context) (output.Sink, error) {
		return run.factory(shutdown)
	}
	stalled := false
	failures := 0
	for {
		cursor, err = drainAvailable(ctx, run.inputPath, run.statePath, cursor, run.maxBatchBytes, requests, stderr)
		if ctx.Err() != nil {
			return finishShip(shutdown, run, cursor)
		}
		switch {
		case err != nil && !stalled:
			fmt.Fprintf(stderr, "ship: %v; delivery paused, retrying with backoff\n", err)
			stalled = true
		case err == nil && stalled:
			fmt.Fprintln(stderr, "ship: recovered; delivery resumed")
			stalled = false
		}
		delay := run.poll
		if err != nil {
			failures++
			delay = shipRetryDelay(run.poll, failures)
		} else {
			failures = 0
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return finishShip(shutdown, run, cursor)
		case <-timer.C:
		}
	}
}

type shipShutdownDeadline time.Duration

func (d shipShutdownDeadline) Error() string {
	return fmt.Sprintf("shutdown deadline %s after the signal", time.Duration(d))
}

func shipShutdownContext(signaled context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(signaled))
	stopAfter := context.AfterFunc(signaled, func() {
		timer := time.AfterFunc(timeout, func() { cancel(shipShutdownDeadline(timeout)) })
		context.AfterFunc(ctx, func() { timer.Stop() })
	})
	return ctx, func() {
		stopAfter()
		cancel(context.Canceled)
	}
}

func finishShip(ctx context.Context, run shipRun, cursor shipCursor) int {
	stderr := run.stderr
	var err error
	for ctx.Err() == nil {
		before := cursor
		cursor, err = drainAvailable(ctx, run.inputPath, run.statePath, cursor, run.maxBatchBytes, run.factory, stderr)
		if err != nil || !shipCursorMoved(before, cursor) {
			break
		}
	}
	if deadline, ok := errors.AsType[shipShutdownDeadline](context.Cause(ctx)); ok {
		fmt.Fprintf(stderr, "ship: final drain stopped at the %v; undelivered records remain in %s\n", deadline, run.inputPath)
	} else if err != nil {
		fmt.Fprintf(stderr, "ship: final drain: %v; undelivered records remain in %s\n", err, run.inputPath)
	}
	return 0
}

func shipCursorMoved(before, after shipCursor) bool {
	return before.checkpoint.FileID != after.checkpoint.FileID ||
		before.checkpoint.Offset != after.checkpoint.Offset ||
		before.rotationEOFID != after.rotationEOFID ||
		before.rotationEOFOffset != after.rotationEOFOffset
}

func shipRetryDelay(base time.Duration, failures int) time.Duration {
	capDelay := maxShipRetryDelay
	if base > capDelay {
		capDelay = base
	}
	delay := base
	for i := 1; i < failures && delay < capDelay; i++ {
		if delay > capDelay/2 {
			delay = capDelay
			break
		}
		delay *= 2
	}
	// Add +/-10% jitter so identically configured hosts do not retry together.
	spread := delay / 5
	if spread <= 0 || delay > time.Duration(1<<62) {
		return delay
	}
	return delay - spread/2 + time.Duration(rand.Int64N(int64(spread)+1))
}

func drainAvailable(ctx context.Context, inputPath, statePath string, cursor shipCursor, maxBytes int64, factory shipSinkFactory, stderr io.Writer) (shipCursor, error) {
	if cursor.pending {
		if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
			return cursor, fmt.Errorf("persist state %s: %w", statePath, err)
		}
		cursor.pending = false
	}
	if ctx.Err() != nil {
		return cursor, nil
	}
	// A fresh or corrupt-then-empty checkpoint that ignores an on-disk rotated
	// backlog would silently jump past it; resume the oldest undrained segment.
	if cursor.checkpoint.FileID == "" && cursor.checkpoint.Offset == 0 && cursor.checkpoint.GuardBytes == 0 {
		resumed, err := cursor.resumeOldestUndrainedRotated(ctx, inputPath, stderr)
		if err != nil {
			return cursor, fmt.Errorf("scan rotated backlog %s: %w", inputPath, err)
		}
		if resumed {
			cursor.pending = true
			if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
				return cursor, fmt.Errorf("persist state %s: %w", statePath, err)
			}
			cursor.pending = false
		}
	}
	for {
		if ctx.Err() != nil {
			return cursor, nil
		}
		moved, err := reanchorShipStart(ctx, inputPath, &cursor)
		if err != nil {
			return cursor, fmt.Errorf("scan rotated backlog %s: %w", inputPath, err)
		}
		if moved {
			cursor.pending = true
			if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
				return cursor, fmt.Errorf("persist state %s: %w", statePath, err)
			}
			cursor.pending = false
		}
		batch, err := readShipBatch(inputPath, cursor.checkpoint, maxBytes)
		if err != nil {
			if os.IsNotExist(err) {
				return cursor, nil
			}
			return cursor, fmt.Errorf("read input %s: %w", inputPath, err)
		}
		if batch.reset {
			fmt.Fprintf(stderr, "ship: checkpointed input %s at offset %d is no longer available; undelivered records may have been pruned or truncated\n", cmp.Or(cursor.checkpoint.FileID, inputPath), cursor.checkpoint.Offset)
			resumed, err := cursor.resumeOldestUndrainedRotated(ctx, inputPath, stderr)
			if err == nil && !resumed {
				cursor.checkpoint = newShipCheckpoint(cursor.checkpoint.DestinationSHA256, batch.activeFileID, 0, nil)
				cursor.rotationEOFID = ""
				cursor.rotationEOFOffset = 0
				err = cursor.checkpoint.markShipSegmentsPassed(ctx, inputPath, true)
			}
			if err != nil {
				return cursor, fmt.Errorf("scan rotated backlog %s: %w", inputPath, err)
			}
			cursor.pending = true
			if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
				return cursor, fmt.Errorf("persist state %s: %w", statePath, err)
			}
			cursor.pending = false
			continue
		}
		if batch.unstable {
			cursor.rotationEOFID = ""
			cursor.rotationEOFOffset = 0
			cursor.unstableRuns++
			if cursor.unstableRuns == 1 {
				fmt.Fprintf(stderr, "ship: %s changed at offset %d while it was being read; retrying next poll\n", inputPath, cursor.checkpoint.Offset)
			}
			return cursor, nil
		}
		cursor.unstableRuns = 0
		if cursor.checkpoint.Offset == 0 && cursor.checkpoint.GuardBytes == 0 && len(batch.blob) > 0 && !batch.rotated {
			cursor.checkpoint = newPendingShipCheckpoint(cursor.checkpoint.DestinationSHA256, batch.fileID, batch.blob)
			cursor.pending = true
			if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
				return cursor, fmt.Errorf("persist state %s: %w", statePath, err)
			}
			cursor.pending = false
		}
		if len(batch.blob) == 0 {
			if batch.n > 0 {
				// readShipBatch reports n>0 with an empty blob only when it
				// skipped an oversized record; the offset must still advance
				// past those bytes or the same record blocks the next read.
				if batch.skippedOversized {
					fmt.Fprintf(stderr, "ship: %s: record at offset %d exceeds %d-byte limit; skipped from HTTP delivery and retained in the input file\n", inputPath, cursor.checkpoint.Offset, maxShipRecordBytes)
				}
				drained := cursor.checkpoint.DrainedFileIDs
				cursor.checkpoint = newShipCheckpoint(
					cursor.checkpoint.DestinationSHA256,
					batch.fileID,
					cursor.checkpoint.Offset+batch.n,
					batch.guard,
				)
				cursor.checkpoint.DrainedFileIDs = keepRotatedDrainedIDs(batch.rotated, drained)
				cursor.pending = true
				if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
					return cursor, fmt.Errorf("persist state %s: %w", statePath, err)
				}
				cursor.pending = false
				continue
			}
			advanced, err := cursor.leaveDrainedRotation(ctx, inputPath, batch)
			if err != nil {
				return cursor, fmt.Errorf("find next rotated input %s: %w", inputPath, err)
			}
			if !advanced {
				return cursor, nil
			}
			cursor.pending = true
			if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
				return cursor, fmt.Errorf("persist state %s: %w", statePath, err)
			}
			cursor.pending = false
			continue
		}
		cursor.rotationEOFID = ""
		cursor.rotationEOFOffset = 0
		acknowledge := func(delivered []byte, skipped bool) error {
			if skipped {
				fmt.Fprintf(stderr, "ship: %s: HTTP 413 rejected %d-byte record at offset %d; skipped from HTTP delivery and retained in the input file\n", inputPath, len(delivered), cursor.checkpoint.Offset)
			}
			drained := cursor.checkpoint.DrainedFileIDs
			cursor.checkpoint = newShipCheckpoint(
				cursor.checkpoint.DestinationSHA256,
				batch.fileID,
				cursor.checkpoint.Offset+int64(len(delivered)),
				delivered,
			)
			cursor.checkpoint.DrainedFileIDs = keepRotatedDrainedIDs(batch.rotated, drained)
			cursor.pending = true
			if err := writeShipCheckpoint(statePath, cursor.checkpoint); err != nil {
				return fmt.Errorf("persist state %s: %w", statePath, err)
			}
			cursor.pending = false
			return nil
		}
		if err := shipBatchAdaptive(ctx, factory, batch.blob, acknowledge); err != nil {
			return cursor, err
		}
	}
}

func keepRotatedDrainedIDs(rotated bool, drained []string) []string {
	if !rotated {
		return nil
	}
	return append([]string(nil), drained...)
}

func (c *shipCursor) leaveDrainedRotation(ctx context.Context, inputPath string, batch shipRead) (bool, error) {
	if !batch.rotated {
		return false, nil
	}
	if c.rotationEOFID != batch.fileID || c.rotationEOFOffset != c.checkpoint.Offset {
		c.rotationEOFID = batch.fileID
		c.rotationEOFOffset = c.checkpoint.Offset
		return false, nil
	}
	drained := appendShipFileID(c.checkpoint.DrainedFileIDs, batch.drainedID, c.fileIDLimit())
	current := rotatedShipCandidate{
		modTime:   batch.modTime,
		nativeSeq: batch.nativeSeq,
		hasNative: batch.hasNative,
	}
	known := append(append([]string(nil), drained...), c.checkpoint.PassedFileIDs...)
	nextID, err := current.nextRotatedShipFileID(ctx, inputPath, known)
	if err != nil {
		return false, err
	}
	if nextID == "" {
		c.checkpoint = newShipCheckpoint(c.checkpoint.DestinationSHA256, batch.activeFileID, 0, nil)
	} else {
		c.checkpoint = newShipCheckpoint(c.checkpoint.DestinationSHA256, nextID, 0, nil)
	}
	c.checkpoint.DrainedFileIDs = drained
	if err := c.checkpoint.markShipSegmentsPassed(ctx, inputPath, nextID == ""); err != nil {
		return false, err
	}
	c.rotationEOFID = ""
	c.rotationEOFOffset = 0
	return true, nil
}

// readShipBatch returns complete NDJSON lines after the checkpoint. File
// identity and a hash of the delivered tail detect rotation even when a new or
// truncated file has already grown beyond the old offset.
func readShipBatch(path string, checkpoint shipCheckpoint, maxBytes int64) (shipRead, error) {
	if maxBytes <= 0 {
		return shipRead{}, fmt.Errorf("batch size must be positive")
	}
	source, err := openShipSource(path, checkpoint)
	if err != nil {
		return shipRead{}, err
	}
	defer source.file.Close()
	if source.reset {
		return shipRead{activeFileID: source.activeFileID, reset: true}, nil
	}
	info, err := source.file.Stat()
	if err != nil {
		return shipRead{}, err
	}
	if _, err := source.file.Seek(checkpoint.Offset, io.SeekStart); err != nil {
		return shipRead{}, err
	}

	br := bufio.NewReader(shipBatchReader{file: source.file})
	var buf bytes.Buffer
	var consumed int64
	var skipped bool
	var skippedGuard []byte
	consumedSum := sha256.New()
	lineSum := sha256.New()
	for buf.Len() == 0 || int64(buf.Len()) < maxBytes {
		lineSum.Reset()
		line, readErr := readShipLine(br, maxShipRecordBytes, lineSum)
		if errors.Is(readErr, errShipRecordTooLarge) {
			// A batch with delivered bytes must stay contiguous for its guard
			// fingerprint, and a record without a terminating newline may still
			// be growing, so in both cases stop and skip on a later empty batch.
			if buf.Len() > 0 || !line.complete {
				break
			}
			consumed += line.consumed
			consumedSum = lineSum
			skipped = true
			skippedGuard = line.tail
			break
		}
		if line.complete {
			if buf.Len() > 0 && int64(buf.Len())+line.consumed > maxBytes {
				break
			}
			_, _ = buf.Write(line.bytes)
			_, _ = consumedSum.Write(line.bytes)
			consumed += line.consumed
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return shipRead{}, readErr
		}
	}
	if consumed > 0 {
		stable, err := shipBatchStillOnDisk(source.file, checkpoint.Offset, consumed, consumedSum.Sum(nil))
		if err != nil {
			return shipRead{}, err
		}
		if !stable {
			return shipRead{fileID: source.fileID, activeFileID: source.activeFileID, modTime: info.ModTime(), rotated: source.rotated, unstable: true}, nil
		}
	}
	// This gate must stay in sync with the only reader of drainedID: the
	// rotated-EOF advance in drainAvailable (rotated segment, empty blob, no
	// bytes consumed). Widening it here recomputes the fingerprint needlessly.
	var drainedID string
	if source.rotated && consumed == 0 && buf.Len() == 0 {
		drainedID, err = shipDrainedFileID(source.file)
		if err != nil {
			return shipRead{}, err
		}
	}
	var nativeSeq uint64
	var hasNative bool
	if source.rotated {
		nativeSeq, hasNative = parseNativeRotatedSeq(filepath.Base(path), filepath.Base(source.file.Name()))
	}
	return shipRead{
		blob:             buf.Bytes(),
		n:                consumed,
		fileID:           source.fileID,
		drainedID:        drainedID,
		activeFileID:     source.activeFileID,
		modTime:          info.ModTime(),
		nativeSeq:        nativeSeq,
		hasNative:        hasNative,
		rotated:          source.rotated,
		skippedOversized: skipped,
		guard:            skippedGuard,
	}, nil
}

var shipTestAfterRead func(n int)

type shipBatchReader struct {
	file *os.File
}

func (r shipBatchReader) Read(p []byte) (int, error) {
	n, err := r.file.Read(p)
	if shipTestAfterRead != nil {
		shipTestAfterRead(n)
	}
	return n, err
}

func openShipSource(path string, checkpoint shipCheckpoint) (shipSource, error) {
	active, err := openShipInput(path)
	if err != nil {
		return shipSource{}, err
	}
	activeID, err := shipFileIdentity(active)
	if err != nil {
		_ = active.Close()
		return shipSource{}, err
	}
	matches, err := shipCheckpointMatches(active, activeID, checkpoint)
	if err != nil {
		_ = active.Close()
		return shipSource{}, err
	}
	if matches {
		return shipSource{file: active, fileID: activeID, activeFileID: activeID}, nil
	}

	rotated, rotatedID, err := findRotatedShipInput(path, checkpoint)
	if err != nil {
		_ = active.Close()
		return shipSource{}, err
	}
	if rotated != nil {
		_ = active.Close()
		return shipSource{
			file:         rotated,
			fileID:       rotatedID,
			activeFileID: activeID,
			rotated:      true,
		}, nil
	}
	if checkpoint.GuardBytes > 0 {
		contentMatches, err := shipCheckpointContentMatches(active, checkpoint)
		if err != nil {
			_ = active.Close()
			return shipSource{}, err
		}
		if contentMatches {
			return shipSource{file: active, fileID: activeID, activeFileID: activeID}, nil
		}
	}
	return shipSource{file: active, activeFileID: activeID, reset: true}, nil
}

func findRotatedShipInput(activePath string, checkpoint shipCheckpoint) (*os.File, string, error) {
	dir := filepath.Dir(activePath)
	base := filepath.Base(activePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", err
	}
	var fallback *os.File
	var fallbackID string
	var candidateErr error
	for _, entry := range entries {
		entryType := entry.Type()
		if entry.IsDir() || entryType&os.ModeSymlink != 0 ||
			(entryType != 0 && !entryType.IsRegular()) ||
			entry.Name() == base || !strings.HasPrefix(entry.Name(), base) {
			continue
		}
		candidatePath := filepath.Join(dir, entry.Name())
		candidate, err := openShipInput(candidatePath)
		if errors.Is(err, os.ErrNotExist) {
			// Pruned since the directory was read.
			continue
		}
		if err != nil {
			if rotatedCandidateMustNotSkip(base, candidatePath, checkpoint.FileID) {
				candidateErr = errors.Join(candidateErr, fmt.Errorf("inspect rotated candidate %s: %w", candidatePath, err))
			}
			continue
		}
		candidateID, err := shipFileIdentity(candidate)
		if err != nil {
			_ = candidate.Close()
			if rotatedCandidateMustNotSkip(base, candidatePath, checkpoint.FileID) {
				candidateErr = errors.Join(candidateErr, fmt.Errorf("identify rotated candidate %s: %w", candidatePath, err))
			}
			continue
		}
		candidateDrainedID, err := shipDrainedFileID(candidate)
		if err != nil {
			_ = candidate.Close()
			if rotatedCandidateMustNotSkip(base, candidatePath, checkpoint.FileID) {
				candidateErr = errors.Join(candidateErr, fmt.Errorf("identify rotated candidate %s: %w", candidatePath, err))
			}
			continue
		}
		if containsShipFileID(checkpoint.DrainedFileIDs, candidateDrainedID) {
			_ = candidate.Close()
			continue
		}
		contentMatches, err := shipCheckpointContentMatches(candidate, checkpoint)
		if err != nil {
			_ = candidate.Close()
			if rotatedCandidateMustNotSkip(base, candidatePath, checkpoint.FileID) {
				candidateErr = errors.Join(candidateErr, fmt.Errorf("inspect rotated candidate %s: %w", candidatePath, err))
			}
			continue
		}
		identityMatches := checkpoint.FileID != "" && candidateID != "" && checkpoint.FileID == candidateID
		if contentMatches && identityMatches {
			if fallback != nil {
				_ = fallback.Close()
			}
			return candidate, candidateID, nil
		}
		if contentMatches && checkpoint.GuardBytes > 0 && fallback == nil {
			fallback = candidate
			fallbackID = candidateID
			continue
		}
		_ = candidate.Close()
	}
	if fallback != nil {
		return fallback, fallbackID, nil
	}
	return nil, "", candidateErr
}

func rotatedCandidateMustNotSkip(base, candidatePath, checkpointFileID string) bool {
	if _, hasNative := parseNativeRotatedSeq(base, filepath.Base(candidatePath)); hasNative {
		return true
	}
	if checkpointFileID == "" {
		return false
	}
	pathID, err := shipPathIdentity(candidatePath)
	return err == nil && pathID != "" && pathID == checkpointFileID
}

type rotatedShipCandidate struct {
	name      string
	fileID    string
	drainedID string
	modTime   time.Time
	nativeSeq uint64
	hasNative bool
}

func parseNativeRotatedSeq(base, name string) (uint64, bool) {
	suffix, ok := strings.CutPrefix(name, base+".")
	if !ok || len(suffix) != 19 {
		return 0, false
	}
	for i := range len(suffix) {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	seq, err := strconv.ParseUint(suffix, 10, 64)
	if err != nil {
		return 0, false
	}
	return seq, true
}

func rotatedCandidateOrderKey(c rotatedShipCandidate) (int64, int64) {
	if c.hasNative {
		return int64(c.nativeSeq / 1_000_000_000), int64(c.nativeSeq % 1_000_000_000)
	}
	return c.modTime.Unix(), int64(c.modTime.Nanosecond())
}

func rotatedCandidateBefore(a, b rotatedShipCandidate) bool {
	if !b.hasNative && b.modTime.IsZero() {
		return false
	}
	aSec, aNSec := rotatedCandidateOrderKey(a)
	bSec, bNSec := rotatedCandidateOrderKey(b)
	if aSec != bSec {
		return aSec < bSec
	}
	return aNSec < bNSec
}

func rotatedCandidateStrictlyOlder(candidate, current rotatedShipCandidate) bool {
	if candidate.hasNative && current.hasNative {
		return candidate.nativeSeq < current.nativeSeq
	}
	if current.modTime.IsZero() {
		return false
	}
	return candidate.modTime.Before(current.modTime)
}

func isShipSiblingEntry(entry os.DirEntry, base string) bool {
	return entry.Type().IsRegular() && entry.Name() != base && strings.HasPrefix(entry.Name(), base)
}

// retainedShipSegments lists the retained numbat record files rotated from
// activePath, oldest first. Candidates that cannot be inspected are reported in
// the error alongside the ones that could.
func retainedShipSegments(ctx context.Context, activePath string) ([]rotatedShipCandidate, error) {
	dir := filepath.Dir(activePath)
	base := filepath.Base(activePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var candidates []rotatedShipCandidate
	var candidateErr error
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !isShipSiblingEntry(entry, base) {
			continue
		}
		candidatePath := filepath.Join(dir, entry.Name())
		nativeSeq, hasNative := parseNativeRotatedSeq(base, entry.Name())
		candidate, err := openShipInput(candidatePath)
		if errors.Is(err, os.ErrNotExist) {
			// Pruned since the directory was read.
			continue
		}
		if err != nil {
			if hasNative {
				candidateErr = errors.Join(candidateErr, fmt.Errorf("inspect rotated candidate %s: %w", candidatePath, err))
			}
			continue
		}
		candidateID, err := shipFileIdentity(candidate)
		var candidateDrainedID string
		if err == nil {
			candidateDrainedID, err = shipDrainedFileID(candidate)
		}
		if err != nil {
			_ = candidate.Close()
			if hasNative {
				candidateErr = errors.Join(candidateErr, fmt.Errorf("identify rotated candidate %s: %w", candidatePath, err))
			}
			continue
		}
		valid, err := isShipRecordFile(candidate)
		info, statErr := candidate.Stat()
		_ = candidate.Close()
		if err != nil || statErr != nil {
			if hasNative {
				candidateErr = errors.Join(candidateErr, fmt.Errorf("inspect rotated candidate %s: %w", candidatePath, errors.Join(err, statErr)))
			}
			continue
		}
		if valid {
			candidates = append(candidates, rotatedShipCandidate{
				name:      entry.Name(),
				fileID:    candidateID,
				drainedID: candidateDrainedID,
				modTime:   info.ModTime(),
				nativeSeq: nativeSeq,
				hasNative: hasNative,
			})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if rotatedCandidateBefore(candidates[i], candidates[j]) {
			return true
		}
		if rotatedCandidateBefore(candidates[j], candidates[i]) {
			return false
		}
		return candidates[i].name < candidates[j].name
	})
	return candidates, candidateErr
}

// nextRotatedShipFileID returns the oldest retained numbat record file that has
// not already been drained. This keeps a long outage spanning several rotations
// from jumping directly from the oldest retained file to the active file.
func (current rotatedShipCandidate) nextRotatedShipFileID(ctx context.Context, activePath string, drained []string) (string, error) {
	candidates, candidateErr := retainedShipSegments(ctx, activePath)
	for _, candidate := range candidates {
		// A retained file older than the segment just drained is a backup or
		// duplicate, not the next rotation. Equal timestamps remain eligible so
		// coarse filesystems favor replay over skipping a segment.
		if !containsShipFileID(drained, candidate.drainedID) && !rotatedCandidateStrictlyOlder(candidate, current) {
			return candidate.fileID, nil
		}
	}
	return "", candidateErr
}

func shipBatch(ctx context.Context, factory shipSinkFactory, blob []byte) error {
	sink, err := factory(ctx)
	if err != nil {
		return fmt.Errorf("build sink: %w", err)
	}
	if _, err := sink.Write(blob); err != nil {
		_ = sink.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err := sink.Close(); err != nil {
		return fmt.Errorf("deliver: %w", err)
	}
	return nil
}

func shipBatchAdaptive(ctx context.Context, factory shipSinkFactory, blob []byte, acknowledge func([]byte, bool) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := shipBatch(ctx, factory, blob)
	if err == nil {
		return acknowledge(blob, false)
	}
	status, hasStatus := output.HTTPStatusCode(err)
	if !hasStatus || status != http.StatusRequestEntityTooLarge {
		return err
	}
	left, right, ok := splitShipBatch(blob)
	if !ok {
		return acknowledge(blob, true)
	}
	if err := shipBatchAdaptive(ctx, factory, left, acknowledge); err != nil {
		return err
	}
	return shipBatchAdaptive(ctx, factory, right, acknowledge)
}

func splitShipBatch(blob []byte) ([]byte, []byte, bool) {
	midpoint := len(blob) / 2
	if next := bytes.IndexByte(blob[midpoint:], '\n'); next >= 0 {
		split := midpoint + next + 1
		if split < len(blob) {
			return blob[:split], blob[split:], true
		}
	}
	if previous := bytes.LastIndexByte(blob[:midpoint], '\n'); previous >= 0 {
		split := previous + 1
		if split < len(blob) {
			return blob[:split], blob[split:], true
		}
	}
	return nil, nil, false
}

func newShipCheckpoint(destination, fileID string, offset int64, delivered []byte) shipCheckpoint {
	cp := shipCheckpoint{
		Version:           shipStateVersion,
		Offset:            offset,
		FileID:            fileID,
		DestinationSHA256: destination,
	}
	if offset == 0 || len(delivered) == 0 {
		return cp
	}
	guard := delivered
	if len(guard) > shipGuardBytes {
		guard = guard[len(guard)-shipGuardBytes:]
	}
	sum := sha256.Sum256(guard)
	cp.GuardOffset = offset - int64(len(guard))
	cp.GuardBytes = len(guard)
	cp.GuardSHA256 = hex.EncodeToString(sum[:])
	return cp
}

func newPendingShipCheckpoint(destination, fileID string, pending []byte) shipCheckpoint {
	cp := newShipCheckpoint(destination, fileID, 0, nil)
	if len(pending) == 0 {
		return cp
	}
	sum := sha256.Sum256(pending)
	cp.GuardBytes = len(pending)
	cp.GuardSHA256 = hex.EncodeToString(sum[:])
	return cp
}

func readShipCursor(path, destination string) (shipCursor, error) {
	empty := shipCursor{checkpoint: newShipCheckpoint(destination, "", 0, nil)}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return empty, nil
		}
		return shipCursor{}, err
	}
	var cp shipCheckpoint
	if json.Unmarshal(b, &cp) != nil || !validShipCheckpoint(cp, destination) {
		empty.resetReason = fmt.Sprintf("state %s is invalid, incompatible, or belongs to another destination", path)
		return empty, nil
	}
	return shipCursor{checkpoint: cp}, nil
}

func validShipCheckpoint(cp shipCheckpoint, destination string) bool {
	if cp.Version != shipStateVersion || cp.Offset < 0 || cp.DestinationSHA256 != destination {
		return false
	}
	if len(cp.DrainedFileIDs) > maxShipDrainedFileIDs || len(cp.PassedFileIDs) > maxShipDrainedFileIDs {
		return false
	}
	if cp.PassedFileIDs != nil && (cp.Offset != 0 || cp.GuardBytes != 0) {
		return false
	}
	for _, id := range cp.PassedFileIDs {
		if id == "" {
			return false
		}
	}
	seenFileIDs := make(map[string]struct{}, len(cp.DrainedFileIDs))
	for _, id := range cp.DrainedFileIDs {
		if id == "" || id == cp.FileID {
			return false
		}
		if _, ok := seenFileIDs[id]; ok {
			return false
		}
		seenFileIDs[id] = struct{}{}
	}
	if cp.GuardBytes == 0 {
		return cp.GuardOffset == 0 && cp.GuardSHA256 == ""
	}
	if cp.GuardOffset < 0 || cp.GuardBytes < 0 || cp.GuardBytes > shipHTTPBufferBytes {
		return false
	}
	if cp.GuardOffset > (1<<63-1)-int64(cp.GuardBytes) {
		return false
	}
	if cp.Offset > 0 && (cp.GuardBytes > shipGuardBytes || cp.GuardOffset+int64(cp.GuardBytes) != cp.Offset) {
		return false
	}
	if cp.Offset == 0 && cp.GuardOffset != 0 {
		return false
	}
	decoded, err := hex.DecodeString(cp.GuardSHA256)
	return err == nil && len(decoded) == sha256.Size
}

func writeShipCheckpoint(path string, cp shipCheckpoint) error {
	b, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), ".numbat-ship-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return replaceShipState(tmp, path)
}

func shipDestinationID(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:])
}

func sameShipPath(a, b string) bool {
	a, errA := filepath.Abs(filepath.Clean(a))
	b, errB := filepath.Abs(filepath.Clean(b))
	if errA != nil || errB != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
