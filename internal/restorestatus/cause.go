package restorestatus

import (
	"errors"
	"syscall"

	"github.com/breed007/Tessera/internal/store/sqlite"
)

// Cause is why a restore could not be applied, worded for the operator,
// and whether trying again can ever work.
type Cause struct {
	Reason    string // Status.Reason
	Message   string // what happened
	Next      string // what to do
	Permanent bool   // no retry fixes it: the staged file is deleted
}

const (
	retryNext   = "Tessera tries again the next time it starts: use Restart Tessera in the Server settings, or cancel the restore here."
	choseOther  = "Restore a different backup, or keep using the current data."
	damagedNext = "Restore a different backup, such as an older download, or keep using the current data. See \"Recovering a damaged database\" in the README."
)

// Classify sorts a failed restore by its cause. A cause that can
// clear up (space, permissions, a busy or read-only disk, an I/O error, or
// one Tessera does not recognize) keeps the staged file for the next start;
// only a cause in the file itself deletes it.
func Classify(err error) Cause {
	switch {
	case errors.Is(err, sqlite.ErrNewerSchema):
		return Cause{"newer", "The backup was made by a newer version of Tessera.", "Restore it with that version or a later one. " + choseOther, true}
	case errors.Is(err, sqlite.ErrForeignSchema):
		return Cause{"foreign_schema", "The backup's database has tables, triggers or definitions Tessera does not create.", choseOther, true}
	case errors.Is(err, sqlite.ErrDamaged):
		return Cause{"damaged", "The backup file is damaged: it fails SQLite's integrity check.", damagedNext, true}
	case errors.Is(err, sqlite.ErrBrokenReferences):
		return Cause{"broken_references", "Rows in the backup refer to rows that are missing, and Tessera cannot repair them.", choseOther, true}
	case errors.Is(err, sqlite.ErrNotTessera):
		return Cause{"not_tessera", "The file is not a Tessera backup.", choseOther, true}
	}
	switch sqlite.ResultCode(err) {
	case sqlite.CodeFull:
		return diskFull()
	case sqlite.CodeReadOnly:
		return readOnly()
	case sqlite.CodeBusy, sqlite.CodeLocked:
		return Cause{"busy", "The database was busy.", retryNext, false}
	case sqlite.CodeIOErr, sqlite.CodeCantOpen:
		return Cause{"io", "A disk read or write failed while the backup was prepared.", "Check the disk and the data directory. " + retryNext, false}
	case sqlite.CodePerm:
		return permissions()
	case sqlite.CodeCorrupt:
		return Cause{"damaged", "The backup file is damaged (SQLite reports it malformed).", damagedNext, true}
	case sqlite.CodeNotADB:
		return Cause{"not_a_database", "The file is not a SQLite database.", damagedNext, true}
	}
	if sqlite.IsPermanent(err) {
		return Cause{"migration", "The backup could not be brought up to date for this version of Tessera.", choseOther, true}
	}
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return diskFull()
	case errors.Is(err, syscall.EROFS):
		return readOnly()
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return permissions()
	case errors.Is(err, syscall.EIO):
		return Cause{"io", "A disk read or write failed while the backup was prepared.", "Check the disk and the data directory. " + retryNext, false}
	}
	return Cause{"other", "The restore could not be completed.", retryNext, false}
}

func diskFull() Cause {
	return Cause{"disk_full", "There was not enough disk space to prepare the backup.", "Free space on the server's disk. " + retryNext, false}
}

func readOnly() Cause {
	return Cause{"read_only", "The data directory or the database could not be written.", "Make the data directory writable by the user Tessera runs as. " + retryNext, false}
}

func permissions() Cause {
	return Cause{"permissions", "Tessera was not allowed to read or write a file in the data directory.", "Give the user Tessera runs as access to the data directory. " + retryNext, false}
}
