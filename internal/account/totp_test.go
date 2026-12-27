package account

import (
	"encoding/base32"
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcSecret is the SHA-1 key from RFC 6238 Appendix B, "12345678901234567890".
var rfcSecret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

// The RFC 6238 Appendix B test vectors for HMAC-SHA-1 (eight digits), and
// the six-digit codes the apps show for the same moments.
func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	key, err := decodeTOTPSecret(rfcSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		unix  int64
		eight string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		at := time.Unix(v.unix, 0)
		if got := hotp(key, uint64(totpStep(at)), 8); got != v.eight {
			t.Errorf("T=%d: eight digits %s, want %s", v.unix, got, v.eight)
		}
		six, err := TOTPCode(rfcSecret, at)
		if err != nil {
			t.Fatal(err)
		}
		if six != v.eight[2:] {
			t.Errorf("T=%d: six digits %s, want %s", v.unix, six, v.eight[2:])
		}
	}
}

// A code is accepted one step either side of now and no further.
func TestTOTPSkewWindow(t *testing.T) {
	now := time.Unix(1234567890, 0)
	for _, d := range []struct {
		offset time.Duration
		ok     bool
	}{
		{-60 * time.Second, false},
		{-30 * time.Second, true},
		{0, true},
		{30 * time.Second, true},
		{60 * time.Second, false},
	} {
		code, _ := TOTPCode(rfcSecret, now.Add(d.offset))
		if _, ok := matchTOTP(rfcSecret, code, now, 0); ok != d.ok {
			t.Errorf("code from %v away: accepted=%v, want %v", d.offset, ok, d.ok)
		}
	}
}

// A step at or before the last accepted one is refused: the same code twice,
// or an older code after a newer one.
func TestTOTPReplayGuard(t *testing.T) {
	now := time.Unix(1234567890, 0)
	code, _ := TOTPCode(rfcSecret, now)
	step, ok := matchTOTP(rfcSecret, code, now, 0)
	if !ok {
		t.Fatal("fresh code refused")
	}
	if _, ok := matchTOTP(rfcSecret, code, now, step); ok {
		t.Error("the same code was accepted twice")
	}
	older, _ := TOTPCode(rfcSecret, now.Add(-30*time.Second))
	if _, ok := matchTOTP(rfcSecret, older, now, step); ok {
		t.Error("an older code was accepted after a newer one")
	}
	newer, _ := TOTPCode(rfcSecret, now.Add(30*time.Second))
	if _, ok := matchTOTP(rfcSecret, newer, now, step); !ok {
		t.Error("the next step's code was refused")
	}
}

func TestTOTPInputShapes(t *testing.T) {
	now := time.Unix(1234567890, 0)
	code, _ := TOTPCode(rfcSecret, now)
	if _, ok := matchTOTP(rfcSecret, code[:3]+" "+code[3:], now, 0); !ok {
		t.Error("a code typed with a space was refused")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := matchTOTP(rfcSecret, bad, now, 0); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if !isSixDigits("123 456") || isSixDigits("abcd-efgh") {
		t.Error("isSixDigits misjudges the shape of a code")
	}
}

func TestNewSecretAndURI(t *testing.T) {
	s := NewTOTPSecret()
	if len(s) != 32 || strings.ContainsAny(s, "=") {
		t.Fatalf("secret %q: want 32 base32 characters without padding", s)
	}
	if s == NewTOTPSecret() {
		t.Error("two secrets were the same")
	}
	uri := OTPAuthURI("ada", "lab-1", s)
	for _, want := range []string{"otpauth://totp/Tessera:ada%40lab-1?", "secret=" + s, "issuer=Tessera", "digits=6", "period=30", "algorithm=SHA1"} {
		if !strings.Contains(uri, want) {
			t.Errorf("URI %s lacks %s", uri, want)
		}
	}
	if got := OTPAuthURI("a b", "", s); !strings.HasPrefix(got, "otpauth://totp/Tessera:a%20b?") {
		t.Errorf("URI without a host: %s", got)
	}
	// Characters that mean something in a URI are escaped in the label, and
	// it reads back as written.
	got := OTPAuthURI("a:b&c+d?e#f/g", "h@st", s)
	if !strings.HasPrefix(got, "otpauth://totp/Tessera:a%3Ab%26c%2Bd%3Fe%23f%2Fg%40h%40st?") {
		t.Errorf("escaped label: %s", got)
	}
	u, err := url.Parse(got)
	if err != nil || u.Path != "/Tessera:a:b&c+d?e#f/g@h@st" || u.Query().Get("secret") != s {
		t.Errorf("label does not read back: %q %v", u, err)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes := newRecoveryCodes()
	if len(codes) != recoveryCodeCount || len(hashes) != recoveryCodeCount {
		t.Fatalf("%d codes, %d hashes", len(codes), len(hashes))
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if len(c) != 19 || strings.Count(c, "-") != 3 {
			t.Errorf("code %q: want xxxx-xxxx-xxxx-xxxx", c)
		}
		if seen[c] {
			t.Errorf("code %q repeated", c)
		}
		seen[c] = true
		if hashRecovery(normalizeRecovery(strings.ToUpper(strings.ReplaceAll(c, "-", " ")))) != hashes[i] {
			t.Errorf("code %q typed in capitals with spaces does not match its hash", c)
		}
		if isSixDigits(c) {
			t.Errorf("code %q looks like an authenticator code", c)
		}
	}
	if normalizeRecovery("O-I-L") != "011" {
		t.Error("letters left out of the alphabet are not read as digits")
	}
}
