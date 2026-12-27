package account

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Time-based one-time passwords (RFC 6238) with the parameters every common
// authenticator app uses by default, Microsoft Authenticator and Google
// Authenticator included: HMAC-SHA-1, six digits, a 30-second step. Other
// parameters are deliberately not offered; several apps ignore them and then
// show codes that never match.
const (
	totpPeriod = 30
	totpDigits = 6
	// totpSkew is how many steps either side of now a code may be from: one
	// step (30 seconds) covers a phone clock that is a little off and a code
	// typed as it rolls over.
	totpSkew = 1
	// totpSecretBytes is the key length: 160 bits, the HMAC-SHA-1 block the
	// RFC recommends.
	totpSecretBytes = 20
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a fresh random key as unpadded base32, the form
// authenticator apps take for manual entry.
func NewTOTPSecret() string {
	b := make([]byte, totpSecretBytes)
	_, _ = rand.Read(b)
	return b32.EncodeToString(b)
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	s = strings.TrimRight(s, "=")
	key, err := b32.DecodeString(s)
	if err != nil || len(key) == 0 {
		return nil, errors.New("totp: secret is not base32")
	}
	return key, nil
}

// hotp is RFC 4226's HOTP value for a counter, as a zero-padded decimal.
func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// totpStep is the RFC 6238 time step a moment falls in.
func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// TOTPCode returns the six-digit code for secret at time t. The server only
// needs it to check codes; it is exported for tests and test tooling that
// have to answer the second step the way an authenticator app would.
func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return hotp(key, uint64(totpStep(t)), totpDigits), nil
}

// matchTOTP looks for code among the steps within totpSkew of now and
// returns the step it matched. Only steps after `after` count, so a code
// already accepted (or one older than it) is refused: that is the replay
// guard, with the newest accepted step stored per account. Every candidate
// is compared, in constant time, whatever matched first.
func matchTOTP(secret, code string, now time.Time, after int64) (int64, bool) {
	code = normalizeCode(code)
	if len(code) != totpDigits {
		return 0, false
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, false
	}
	cur := totpStep(now)
	var found int64
	ok := false
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		want := hotp(key, uint64(s), totpDigits)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && s > after && !ok {
			found, ok = s, true
		}
	}
	return found, ok
}

// normalizeCode drops the spaces and dashes people type or paste between
// groups of digits.
func normalizeCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
}

// isSixDigits reports whether a typed code has the shape of an
// authenticator code rather than a recovery code.
func isSixDigits(code string) bool {
	c := normalizeCode(code)
	if len(c) != totpDigits {
		return false
	}
	for _, r := range c {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// labelEscape percent-escapes everything but the unreserved characters of
// RFC 3986. url.PathEscape leaves ':', '@', '&' and '+' as they are.
func labelEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// OTPAuthURI is the otpauth:// link an authenticator app reads from the QR
// code. The label names the account and, when known, the host, so several
// Tessera servers stay apart in the app's list: "Tessera: alice@lab-1".
// The parameters are spelled out even where they match the defaults, which
// is what the apps expect to find.
func OTPAuthURI(username, host, secret string) string {
	acct := username
	if host != "" {
		acct = username + "@" + host
	}
	// The colon between issuer and account is the separator the Key URI
	// format defines; everything else in the label is percent-escaped, so a
	// ':' '&' '+' '@' or '?' in a user or host name cannot split it.
	label := labelEscape("Tessera") + ":" + labelEscape(acct)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", "Tessera")
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
