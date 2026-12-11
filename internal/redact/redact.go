// Package redact removes credentials from text such as the error an HTTP
// client returns: `Get "http://dns.example/api?token=…": dial tcp …:
// connection refused`. Collector errors are stored, logged, shown on the
// sources screen and written to the change history, so every collector
// error passes through Error before it goes anywhere (2.0 U6).
//
// What it removes:
//   - from every URL: the userinfo, the fragment, every query value and every
//     ";name=value" path parameter. A URL in double quotes, as Go's errors
//     quote one, is taken whole up to the closing quote, so a space inside a
//     value or the userinfo does not end it early;
//   - outside URLs: the value after a common secret name written as
//     "token: …", "password=…", "apikey …" or URL-encoded "token%3D…" (see
//     secretName), and the credential in an "Authorization: Basic …" header.
//
// What it leaves alone, so an error stays readable: a host and port that
// happen to start with a secret's name ("dial tcp token:443"), a small
// count after one ("sid 5 of 12"), and after "name: " a parenthetical of
// words with no digits ("password: (none set)"). After "ticket: ",
// "token: " or "sid: " only, a short lowercase word followed by more words
// is read as a sentence ("decode ticket: invalid character …"); those names
// head protocol messages, while a password, community or key is chosen by a
// person and can be any word, so after those names every value is masked.
//
// What it cannot remove: a secret in a URL's path segments or host name, or
// a bare secret with no name in front of it. Nothing can tell those from an
// ordinary path or host. The rule that follows is for every collector: a
// credential goes in a header, a request body, or at worst a named query
// parameter, never in a path segment or host label. The collectors keep it:
// UniFi, Proxmox, Pi-hole and Technitium send theirs in headers or the body,
// AdGuard uses basic auth, and Fingerbank's key is a named query parameter.
package redact

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
)

// Mask replaces a removed value.
const Mask = "redacted"

// A URL is a scheme, a colon and at least one slash ("http:/h" is a typo a
// server can still echo back). quotedURLRe takes a quoted one up to its
// closing quote; urlRe takes an unquoted one up to whitespace or a quote.
var (
	quotedURLRe = regexp.MustCompile(`(?i)"([a-z][a-z0-9+.-]*:/[^"]*)"`)
	urlRe       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*:/[^\s\p{Z}"'<>` + "`" + `]+`)
)

// secretName names a credential. The value after "name: ", "name=" or
// "name " is masked; the plain-space form only for a value that looks like
// a secret (see looksSecret), so "the token is invalid" stays readable. A
// JSON key ("token":"…") counts as "name:". A bearer token is always masked.
//
// Also named: SNMP communities, private keys, and the cookies and headers
// the collectors' controllers use (Proxmox PVEAuthCookie and
// CSRFPreventionToken, UniFi unifises and csrf_token).
const secretName = `(?:access[_-]?token|api[_-]?key|apikey|api[_-]?token|auth[_-]?token|bearer|client[_-]?secret|community|csrf[_-]?token|csrfpreventiontoken|passphrase|passwd|password|private[_ -]?key|pveauthcookie|pwd|secret|session[_-]?id|sid|ticket|token|unifises)`

// quoted is a quoted value, backslash escapes included, so `"ab\"cd"` is
// one value and not "ab\" followed by cd.
const quoted = `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`

var (
	// The separator is ":" or "=", either of them URL-encoded (%3A, %3D).
	namedRe = regexp.MustCompile(`(?i)\b(` + secretName + `)("?\s*(?:[:=]|%3[ad])\s*)(` + quoted + `|[^\s"',;&)]+)`)
	spaceRe = regexp.MustCompile(`(?i)\b(` + secretName + `)(\s+)(` + quoted + `|[^\s"',;&)]+)`)
	// authRe is an Authorization header's scheme and credential.
	authRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization"?\s*[:=]\s*"?(?:basic|bearer|digest|negotiate|pveapitoken)[\s=]+)([^\s"',;]+)`)
	// portRe is a port: "token:443" in "dial tcp token:443" is a host.
	portRe = regexp.MustCompile(`^\d{1,5}:?$`)
	// wordRe is a short lowercase word; proseRe is what follows one in a
	// sentence. A longer run of letters is more likely a generated value.
	wordRe  = regexp.MustCompile(`^[a-z]{1,12}$`)
	proseRe = regexp.MustCompile(`^ [a-z]`)
	// sentenceNames are the names whose value may be a sentence instead.
	sentenceNames = map[string]bool{"ticket": true, "token": true, "sid": true}
)

// Text returns s with credentials removed, as the package comment
// describes. URL query keys and parameter names stay, so "?token=redacted"
// still says which parameter was sent.
func Text(s string) string {
	if strings.Contains(s, ":/") {
		s = quotedURLRe.ReplaceAllStringFunc(s, func(m string) string { return `"` + oneURL(m[1:len(m)-1]) + `"` })
		s = urlRe.ReplaceAllStringFunc(s, oneURL)
	}
	s = authRe.ReplaceAllString(s, "${1}"+Mask)
	s = maskNamed(s)
	return spaceRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := spaceRe.FindStringSubmatch(m)
		if !strings.EqualFold(sub[1], "bearer") && !looksSecret(sub[3]) {
			return m
		}
		return sub[1] + sub[2] + Mask
	})
}

// maskNamed masks the value in each "name: value" or "name=value", except
// where the package comment says it leaves one alone.
func maskNamed(s string) string {
	idx := namedRe.FindAllStringSubmatchIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		name, sep, val, rest := s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]], s[m[7]:]
		if notSecret(strings.ToLower(name), sep, val, rest) {
			continue
		}
		b.WriteString(s[last:m[6]])
		b.WriteString(Mask)
		last = m[7]
	}
	b.WriteString(s[last:])
	return b.String()
}

// notSecret reports whether a named value is ordinary text, as the package
// comment describes. Only a plain ":" separator qualifies; "=", "%3D" and a
// JSON key always mask.
func notSecret(name, sep, val, rest string) bool {
	if val == Mask || strings.ContainsAny(sep, `"=%`) {
		return val == Mask
	}
	if sep == ":" {
		return portRe.MatchString(val) && (rest == "" || rest[0] == ':' || rest[0] == ' ')
	}
	if strings.HasPrefix(val, "(") {
		return wordsInParens(val + rest)
	}
	return sentenceNames[name] && wordRe.MatchString(val) && proseRe.MatchString(rest)
}

// wordsInParens reports whether s starts with a parenthetical of at least
// two words and no digits, such as "(none set)".
func wordsInParens(s string) bool {
	end := strings.IndexByte(s, ')')
	if end < 0 {
		return false
	}
	inner := s[1:end]
	return strings.Contains(inner, " ") && !strings.ContainsAny(inner, "0123456789")
}

// looksSecret reports whether a value after a secret's name, separated by a
// space only, is a credential rather than an ordinary word: quoted, or
// holding a digit, or mixing cases, or long.
func looksSecret(v string) bool {
	if v == Mask {
		return false
	}
	// A small count, as in "sid 5 of 12", is not a credential.
	if len(v) <= 3 && strings.Trim(v, "0123456789") == "" {
		return false
	}
	if strings.HasPrefix(v, `"`) || strings.HasPrefix(v, `'`) || len(v) >= 20 {
		return true
	}
	var digit, upper, lower bool
	for _, r := range v {
		digit = digit || unicode.IsDigit(r)
		upper = upper || unicode.IsUpper(r)
		lower = lower || unicode.IsLower(r)
	}
	return digit || (upper && lower)
}

// oneURL redacts one URL.
func oneURL(raw string) string {
	// An unquoted URL may end with punctuation that is not part of it.
	trail := ""
	for len(raw) > 0 && strings.ContainsRune(".,:)]}", rune(raw[len(raw)-1])) {
		trail = raw[len(raw)-1:] + trail
		raw = raw[:len(raw)-1]
	}
	base, query, hasQuery := strings.Cut(raw, "?")
	base, _, _ = strings.Cut(base, "#")
	if hasQuery {
		query, _, _ = strings.Cut(query, "#")
	}
	scheme, rest, _ := strings.Cut(base, ":")
	slashes := len(rest) - len(strings.TrimLeft(rest, "/"))
	rest = rest[slashes:]
	// userinfo: whatever sits before the last "@" of the authority.
	auth, path, hasPath := strings.Cut(rest, "/")
	if i := strings.LastIndex(auth, "@"); i >= 0 {
		auth = auth[i+1:]
	}
	out := scheme + ":" + strings.Repeat("/", slashes) + maskParams(auth)
	if hasPath {
		out += "/" + maskParams(path)
	}
	if hasQuery {
		out += "?" + maskQuery(query)
	}
	return out + trail
}

// maskParams masks the value of each ";name=value" parameter in a path.
func maskParams(p string) string {
	if !strings.Contains(p, ";") {
		return p
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		head, params, ok := strings.Cut(seg, ";")
		if ok {
			segs[i] = head + ";" + maskQuery(params)
		}
	}
	return strings.Join(segs, "/")
}

// maskQuery keeps each key and replaces each value; "&" and ";" both
// separate parameters. A part with no "=" may itself be the secret, so it
// is replaced whole.
func maskQuery(q string) string {
	var b strings.Builder
	start := 0
	for i := 0; i <= len(q); i++ {
		if i < len(q) && q[i] != '&' && q[i] != ';' {
			continue
		}
		part := q[start:i]
		if k, _, hasValue := strings.Cut(part, "="); hasValue {
			b.WriteString(k + "=" + Mask)
		} else if part != "" {
			b.WriteString(Mask)
		}
		if i < len(q) {
			b.WriteByte(q[i])
		}
		start = i + 1
	}
	return b.String()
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
