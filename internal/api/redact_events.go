package api

import (
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/breed007/Tessera/internal/entity"
)

// eventRedactor takes hidden devices' addresses and MACs out of the text of
// events a viewer may see (2.1.1). Events about a hidden device are left out
// by the device they are about; this covers the rest: an event of a visible
// device recorded while it was on a hidden device's address ("Offline: name
// (address)"), or a visible device that took over a hidden device's
// last-known address ("New device: name (address)"). The zero value changes
// nothing, for a reader who may see hidden devices.
//
// Only text that parses as an address or a MAC is matched. Names are not:
// the name an event renders is the name of the device it is about, which is
// visible (or the event is left out), and a word matched against the hidden
// devices' host names would rewrite visible history wherever one of them is
// an ordinary word ("offline", "nas") and tell a viewer that name.
//
// Webhooks are not redacted: they go to an endpoint the administrator set,
// and administrators see hidden devices.
type eventRedactor struct {
	hidden map[string]bool // hidden subjects, as hiddenSubjects returns them
}

// redactedToken is what stands in for a hidden address or MAC.
const redactedToken = "[hidden]"

// eventToken matches the runs of text that can be an address (with a port,
// in brackets, or with an ip: key prefix) or a MAC in any common spelling.
var eventToken = regexp.MustCompile(`[\[:0-9A-Za-z][0-9A-Za-z.:_%\[\]-]*`)

// hiddenKey returns the subject key tok names when it is an address or a
// MAC, in the form the hidden set uses, or "".
func hiddenKey(tok string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(tok, "ip:"), "mac:")
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone("").String()
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap().WithZone("").String()
	}
	if hw, err := net.ParseMAC(s); err == nil && len(hw) == 6 {
		return hw.String()
	}
	return ""
}

func (er eventRedactor) text(s string) string {
	if len(er.hidden) == 0 || s == "" {
		return s
	}
	return eventToken.ReplaceAllStringFunc(s, func(tok string) string {
		core := strings.TrimRight(tok, ".:")
		if k := hiddenKey(core); k != "" && er.hidden[k] {
			return redactedToken + tok[len(core):]
		}
		return tok
	})
}

// event returns e with hidden addresses and MACs replaced in its message
// and its old and new values.
func (er eventRedactor) event(e entity.Event) entity.Event {
	e.Message, e.Old, e.New = er.text(e.Message), er.text(e.Old), er.text(e.New)
	return e
}

// hiddenForEvents is hiddenSubjects for a read of the change history, with
// the redactor for the events' text: a real one for a viewer, the zero one
// for an operator or admin.
func (s *Server) hiddenForEvents(r *http.Request) (map[string]bool, eventRedactor, error) {
	hidden, err := s.hiddenSubjects(r)
	if err != nil || canSeeHidden(r) {
		return hidden, eventRedactor{}, err
	}
	return hidden, eventRedactor{hidden: hidden}, nil
}
