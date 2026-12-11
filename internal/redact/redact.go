// Package redact removes credentials from text that quotes a URL, such as the
// error an HTTP client returns: `Get "http://dns.example/api?token=…": dial
// tcp …: connection refused`. Collector errors are stored, logged, shown on
// the sources screen and written to the change history, so every collector
// error passes through Error before it goes anywhere (2.0 U6).
package redact

import (
	"errors"
	"regexp"
	"strings"
)

// Mask replaces a removed query value.
const Mask = "redacted"

// urlRe matches a URL as an error quotes it: a scheme, "://", and everything
// up to whitespace or a quote.
var urlRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>` + "`" + `]+`)

// Text returns s with every URL in it stripped of its userinfo, its fragment
// and every query value. Query keys stay, so "?token=redacted" still says
// which parameter was sent.
func Text(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urlRe.ReplaceAllStringFunc(s, one)
}

func one(raw string) string {
	// An error may end a quoted URL with punctuation that is not part of it.
	trail := ""
	for len(raw) > 0 && strings.ContainsRune(".,;:)]}", rune(raw[len(raw)-1])) {
		trail = raw[len(raw)-1:] + trail
		raw = raw[:len(raw)-1]
	}
	base, query, hasQuery := strings.Cut(raw, "?")
	base, _, _ = strings.Cut(base, "#")
	if hasQuery {
		query, _, _ = strings.Cut(query, "#")
	}
	// userinfo: whatever sits between "://" and the last "@" of the authority.
	scheme, rest, _ := strings.Cut(base, "://")
	auth, path, hasPath := strings.Cut(rest, "/")
	if i := strings.LastIndex(auth, "@"); i >= 0 {
		auth = auth[i+1:]
	}
	out := scheme + "://" + auth
	if hasPath {
		out += "/" + path
	}
	if hasQuery {
		out += "?" + maskQuery(query)
	}
	return out + trail
}

// maskQuery keeps each key and replaces each value. A part with no "=" may
// itself be the secret, so it is replaced whole.
func maskQuery(q string) string {
	parts := strings.Split(q, "&")
	for i, p := range parts {
		k, _, hasValue := strings.Cut(p, "=")
		if !hasValue {
			if p != "" {
				parts[i] = Mask
			}
			continue
		}
		parts[i] = k + "=" + Mask
	}
	return strings.Join(parts, "&")
}

// Error returns err with its text redacted. errors.Is still sees the
// original (a canceled context is still recognized); nothing unwraps to it,
// so its text cannot be read back. Nil stays nil, and an error
// with nothing to redact is returned as it is.
func Error(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	clean := Text(msg)
	if clean == msg {
		return err
	}
	return &redacted{msg: clean, err: err}
}

type redacted struct {
	msg string
	err error
}

func (r *redacted) Error() string { return r.msg }

// Is lets errors.Is see through to the original without exposing its text.
func (r *redacted) Is(target error) bool { return errors.Is(r.err, target) }
