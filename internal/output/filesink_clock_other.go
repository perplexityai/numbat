//go:build unix && !linux

package output

import "time"

// fileClockNow approximates the clock used for file timestamps.
func fileClockNow() time.Time { return time.Now() }
