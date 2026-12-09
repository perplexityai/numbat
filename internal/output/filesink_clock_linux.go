package output

import (
	"time"

	"golang.org/x/sys/unix"
)

// fileClockNow reads the coarse clock Linux uses for file timestamps, so a
// rotation can tell when a newly written file will carry a later mtime.
func fileClockNow() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME_COARSE, &ts); err != nil {
		return time.Now()
	}
	return time.Unix(ts.Unix())
}
