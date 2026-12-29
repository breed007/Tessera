package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/breed007/Tessera/internal/app"
)

// Start-up refusals that a restart cannot fix exit with the status the
// systemd unit does not restart on (RestartPreventExitStatus=78); other
// failures exit 1, and a subcommand's own status is kept.
func TestExitFor(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code int
	}{
		"config refusal":  {fmt.Errorf("start: %w", app.Refused(errors.New("api: tls: cannot load"))), 78},
		"in use":          {fmt.Errorf("start: %w", app.ErrInUse), 78},
		"no lock":         {app.ErrNoLock, 78},
		"other failure":   {errors.New("api server failed"), 1},
		"subcommand code": {exitStatus{code: 2, err: errors.New("x")}, 2},
	} {
		if code, msg := exitFor(tc.err); code != tc.code || msg == "" {
			t.Errorf("%s: exitFor = %d, %q; want %d with a message", name, code, msg, tc.code)
		}
	}
	if app.ExitInUse != 78 {
		t.Errorf("ExitInUse = %d, want 78 to match deploy/tessera.service", app.ExitInUse)
	}
}
