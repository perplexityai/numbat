//go:build !unix

package main

import (
	"fmt"
	"io"
)

func (opts hookOptions) listen(_ string, stderr io.Writer) int {
	fmt.Fprintln(stderr, "hook: --listen is supported only on Unix")
	return 1
}
