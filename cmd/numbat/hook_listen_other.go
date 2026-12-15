//go:build !unix

package main

import (
	"fmt"
	"io"
)

// listen reports that --listen needs Unix socket file permissions, which this
// platform does not enforce.
func (opts hookOptions) listen(_ string, stderr io.Writer) int {
	fmt.Fprintln(stderr, "hook: --listen is supported only on Unix")
	return 1
}
