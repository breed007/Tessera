package collector

import (
	"slices"
	"strings"
	"sync"

	"github.com/breed007/Tessera/internal/netid"
)

// Part is what one part of a collector's read returned: a guest on a
// hypervisor node, or one DNS source.
type Part struct {
	Devices  int
	Subjects []string // MACs and addresses, in any common form
}

// Parts remembers what each part of a collector's read last returned, so a
// cycle that reads some parts and not others can name the devices it could
// not vouch for (2.0 E6). Part keys are slash-separated paths, and a failed
// key covers every remembered part under it: "node1/qemu" covers
// "node1/qemu/101".
//
// The memory starts empty. Until one cycle has read every part, a partial
// failure is reported as a failed cycle: the collector cannot yet say which
// devices the unread parts hold, so it holds them all, as before.
type Parts struct {
	mu       sync.Mutex
	last     map[string]Part
	complete bool
}

// Report sends one cycle to h. read holds the parts read this cycle, failed
// the keys that could not be read, and err the first error.
func (p *Parts) Report(h *Health, read map[string]Part, failed []string, err error) {
	devices := 0
	for _, r := range read {
		devices += r.Devices
	}
	if err == nil && len(failed) == 0 {
		p.mu.Lock()
		p.last, p.complete = read, true
		p.mu.Unlock()
		h.Cycle(devices)
		return
	}
	if err == nil {
		err = errPartial
	}
	p.mu.Lock()
	if len(read) == 0 || len(failed) == 0 || !p.complete {
		p.mu.Unlock()
		h.CycleFailed(err)
		return
	}
	covered := func(key string) bool {
		return slices.ContainsFunc(failed, func(f string) bool { return key == f || strings.HasPrefix(key, f+"/") })
	}
	// A device read this cycle under another key moved there (a guest
	// migrated off a node that is down): it is counted where it was read,
	// not again from the part that could not be (2.0 B1).
	seen := map[string]bool{}
	for _, r := range read {
		for _, s := range r.Subjects {
			if n := normSubject(s); n != "" {
				seen[n] = true
			}
		}
	}
	movedAway := func(old Part) bool {
		return slices.ContainsFunc(old.Subjects, func(s string) bool { return seen[normSubject(s)] })
	}
	var unread []string
	next := map[string]Part{}
	for key, old := range p.last {
		if _, ok := read[key]; ok || !covered(key) || movedAway(old) {
			continue // read again, here or elsewhere, or gone from a part that read fine
		}
		next[key] = old
		devices += old.Devices
		for _, s := range old.Subjects {
			if n := normSubject(s); n != "" && !slices.Contains(unread, n) {
				unread = append(unread, n)
			}
		}
	}
	for key, r := range read {
		next[key] = r
	}
	p.last = next
	p.mu.Unlock()
	slices.Sort(unread)
	if unread == nil {
		unread = []string{}
	}
	h.CyclePartial(devices, unread, err)
}

type partialError struct{}

func (partialError) Error() string { return "part of the read failed" }

var errPartial error = partialError{}

// normSubject puts a MAC or an address in the form the observation log
// stores, so the health tracker can match it against a host's subjects.
func normSubject(s string) string {
	if m, err := netid.NormalizeMAC(s); err == nil {
		return m
	}
	if ip, _, err := netid.NormalizeIP(s); err == nil {
		return ip
	}
	return ""
}
