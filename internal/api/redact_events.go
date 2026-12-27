package api

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/breed007/Tessera/internal/entity"
)

// eventRedactor takes hidden devices' addresses, MACs and host names out of
// the text of events a viewer may see (2.1.1). Events about a hidden device
// are left out by the device they are about; this covers the rest: an event
// of a visible device recorded while it was on a hidden device's address
// ("Offline: name (address)"), or a visible device that took over a hidden
// device's last-known address ("New device: name (address)"). The zero value
// changes nothing, for a reader who may see hidden devices.
//
// Webhooks are not redacted: they go to an endpoint the administrator set,
// and administrators see hidden devices.
type eventRedactor struct {
	hidden map[string]bool // hidden subjects, as hiddenSubjects returns them
	names  map[string]bool // hidden devices' host names, normalized
}

// redactedToken is what stands in for a hidden address, MAC or name.
const redactedToken = "[hidden]"

// eventToken matches the runs of text that can be an address, a MAC or a
// host name. A trailing dot or colon is punctuation, not part of the token.
var eventToken = regexp.MustCompile(`[0-9A-Za-z][0-9A-Za-z.:_%-]*`)

func (er eventRedactor) text(s string) string {
	if len(er.hidden) == 0 && len(er.names) == 0 || s == "" {
		return s
	}
	return eventToken.ReplaceAllStringFunc(s, func(tok string) string {
		core := strings.TrimRight(tok, ".:")
		k := strings.ToLower(core)
		if er.hidden[k] || er.hidden[core] || er.names[k] {
			return redactedToken + tok[len(core):]
		}
		return tok
	})
}

// event returns e with hidden addresses, MACs and names replaced in its
// message and its old and new values.
func (er eventRedactor) event(e entity.Event) entity.Event {
	e.Message, e.Old, e.New = er.text(e.Message), er.text(e.Old), er.text(e.New)
	return e
}

// hiddenForEvents is hiddenSubjects for a read of the change history, with
// the redactor for the events' text: a real one for a viewer, the zero one
// for an operator or admin.
func (s *Server) hiddenForEvents(r *http.Request) (map[string]bool, eventRedactor, error) {
	if canSeeHidden(r) {
		hidden, err := s.hiddenSubjects(r)
		return hidden, eventRedactor{}, err
	}
	snap, err := s.entitiesAll(r.Context())
	if err != nil {
		return nil, eventRedactor{}, err
	}
	hidden, names, err := s.viewerHiddenNames(r.Context(), snap)
	if err != nil {
		return nil, eventRedactor{}, err
	}
	return hidden, eventRedactor{hidden: hidden, names: names}, nil
}
