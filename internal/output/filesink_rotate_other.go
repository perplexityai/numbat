//go:build !unix

package output

import "errors"

func newAppendSink(path string) (Sink, error) {
	return openFileSink(path, true)
}

// NewFileSinkAppendRotating is unavailable off Unix: rotation renames the file
// while other writers may hold it open, and its cross-process safety relies on
// flock.
func NewFileSinkAppendRotating(string, FileRotation) (Sink, error) {
	return nil, errors.New("file sink: size-based rotation is supported only on Unix")
}
