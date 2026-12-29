package restorestatus

import (
	"fmt"
	"strings"
)

// Size is a byte count as the messages show it, in the units Settings
// uses for file sizes.
func Size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", max(1, (n+512)/1024))
	}
}

// NeedFor is the free space applying a restore of a backup this size
// takes, about the backup's size again: the write-ahead log of the update
// and the copy a table rebuild or VACUUM makes.
func NeedFor(backup int64) int64 { return backup }

// ClassifyAt is Classify for a restore of a backup of the given size into
// dir. A failure SQLite reports only as an I/O error or a file it could
// not open is a full disk when dir has less free space than the restore
// needs, and a full disk says how much space is needed and how much is
// free.
func ClassifyAt(err error, dir string, need int64) Cause {
	c := Classify(err)
	free, known := Free(dir)
	if c.Reason == "io" && known && need > 0 && free < need {
		c = diskFull()
	}
	if c.Reason == "disk_full" {
		c.Message, c.Next = spaceWords(dir, need, free, known)
	}
	return c
}

// spaceWords is the message and next step for a full disk.
func spaceWords(dir string, need, free int64, known bool) (string, string) {
	var msg strings.Builder
	msg.WriteString("There was not enough disk space to prepare the backup")
	if need > 0 {
		fmt.Fprintf(&msg, ": it needs about %s free in %s", Size(need), dir)
		if known {
			fmt.Fprintf(&msg, ", and %s is free", Size(free))
		}
	}
	msg.WriteString(".")
	next := "Free space on the server's disk. "
	if need > 0 && known && need > free {
		next = fmt.Sprintf("Free at least %s more on that disk. ", Size(need-free))
	} else if need > 0 {
		next = fmt.Sprintf("Free space on that disk, so that at least %s is free. ", Size(need))
	}
	return msg.String(), next + retryNext
}
