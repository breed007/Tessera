package account_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/breed007/Tessera/internal/account"
)

// New names that only look like another are refused (2.1.1 item 3): an
// invisible filler or a space other than U+0020 inside the name, and letters
// from two scripts. Names in one script, and the CJK mixes the Unicode
// highly restrictive profile allows, are kept.
func TestCleanUsernameRefusesLookAlikeForms(t *testing.T) {
	for _, n := range []string{
		"ad\u3164a", "ada\u3164", "\u3164", "ad\u115fa", "ad\uffa0a", // Hangul fillers
		"ad\u034fa", "ada\ufe0f", // combining grapheme joiner, variation selector
		"ad\u200da", "\U0001f469\u200da", "a\u200d\U0001f4bb", "a\ufe0f\u20e3", // ZWJ not between emoji, selector off a keycap
		"ad\u00a0a", "ad\u2003a", "ad\u3000a", "ad\u2800a", // no-break, em, ideographic, braille blank
		"a\U0001f3fd\u200d\U0001f680", "\U0001f3fd\u200d\U0001f680", "\U0001f9d1\U0001f3fd\u200da", // ZWJ after a modifier with no emoji before it, or nothing after
		"ad\U000e0067a", "ada\U000e007f", "\U000e0067\U000e0062\U000e007f", // stray tags, tags with no flag
		"\U0001f3f4\U000e007f", "\U0001f3f3\U000e0067\U000e007f", "\U0001f3f4\U000e0067\U000e0062", // no tags, another flag, no cancel tag
		"\U0001f3f4\U000e0067\U000e007f\U000e007f", "\U0001f3f4\U000e0067\U000e007f\U000e0067\U000e007f", // a second cancel, a second run of tags
		"\U0001f3f4\U000e0067\U000e0001\U000e007f", // language tag U+E0001 is not a subdivision tag
		// tag text other than a subdivision code: capitals, spaces, too short, too long
		"vera \U0001f3f4\U000e0049\U000e0047\U000e004e\U000e004f\U000e0052\U000e0045\U000e0020\U000e004d\U000e0045\U000e007f", "\U0001f3f4\U000e0047\U000e0042\U000e0045\U000e004e\U000e0047\U000e007f",
		"\U0001f3f4\U000e0067\U000e007f", "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e0078\U000e0079\U000e007a\U000e007f", "\U0001f3f4\U000e0067\U000e0062\U000e002d\U000e0065\U000e006e\U000e0067\U000e007f",
	} {
		if _, err := account.CleanUsername(n); !errors.Is(err, account.ErrUsernameChars) {
			t.Errorf("CleanUsername(%q) = %v, want ErrUsernameChars", n, err)
		}
	}
	if _, err := account.CleanUsername("za\u0301\u0300\u0302\u0303\u0308\u0304lgo"); !errors.Is(err, account.ErrUsernameMarks) {
		t.Errorf("six marks on one letter (five after NFC) = %v, want ErrUsernameMarks", err)
	}
	for _, n := range []string{"\u0430dmin", "p\u0430ypal", "ad\u03bfa"} { // Cyrillic a, Greek omicron
		if _, err := account.CleanUsername(n); !errors.Is(err, account.ErrUsernameScripts) {
			t.Errorf("CleanUsername(%q) = %v, want ErrUsernameScripts", n, err)
		}
	}
	for _, n := range []string{"ada lovelace", "jos\u00e9", "\u0430\u0434\u0430", "\u7530\u4e2d\u305f\u308d\u3046", "kim \ud55c\uad6d", "ops-2", "\uff41\uff44\uff41",
		"\u2764\ufe0f ada", "ada \u2600\ufe0e", "vi\u1ec7t", "a\u0301\u0300\u0302",
		"\U0001f469\u200d\U0001f4bb ada", "\U0001f3f3\ufe0f\u200d\U0001f308", "team 1\ufe0f\u20e3", "#\ufe0f\u20e3 ops",
		// emoji with VS16/VS15, Vietnamese, three marks, ZWJ and keycap emoji, Hebrew shin with four marks
		"\u05e9\u05bc\u05c1\u05b8\u0591\u05dd",
		// a skin tone, then ZWJ
		"\U0001f9d1\U0001f3fd\u200d\U0001f680", "ada \U0001f469\U0001f3fd\u200d\U0001f4bb", "\U0001f469\U0001f3ff\u200d\U0001f91d\u200d\U0001f469\U0001f3fb",
		// the flags of England and Scotland
		"\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f fan", "ops \U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f",
	} {
		if _, err := account.CleanUsername(n); err != nil {
			t.Errorf("CleanUsername(%q) = %v, want it kept", n, err)
		}
	}
}

// A new name is at most 64 code points after NFC, whatever it is made of;
// a run of tag characters is no way around that.
func TestCleanUsernameLength(t *testing.T) {
	if _, err := account.CleanUsername(strings.Repeat("a", 64)); err != nil {
		t.Errorf("64 letters: %v", err)
	}
	if _, err := account.CleanUsername("e" + strings.Repeat("\u0301", 1) + strings.Repeat("a", 63)); err != nil {
		t.Errorf("64 code points after NFC: %v", err)
	}
	for _, n := range []string{strings.Repeat("a", 65), strings.Repeat("\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f", 10)} {
		if _, err := account.CleanUsername(n); !errors.Is(err, account.ErrUsernameLength) {
			t.Errorf("CleanUsername(%d code points) = %v, want ErrUsernameLength", len([]rune(n)), err)
		}
	}
	long := "\U0001f3f4" + strings.Repeat("\U000e0067", 100000) + "\U000e007f"
	if _, err := account.CleanUsername(long); err == nil {
		t.Error("a 100,000-tag flag was accepted")
	}
}

// Names compare in NFKC with case folding and invisible code points
// dropped: full-width letters, ligatures, a no-break space and the Hangul
// filler all fold to the plain name. Cyrillic and Latin look-alikes stay
// apart; that is what the script rule is for.
func TestNameKeyFoldsCompatibilityForms(t *testing.T) {
	for _, pair := range [][2]string{
		{"\uff21\uff24\uff21", "ada"}, // full-width
		{"\ufb01nn", "finn"},          // fi ligature
		{"ada\u00a0l", "ADA L"},       // no-break space
		{"ad\u3164a", "ada"},          // Hangul filler
		{"Stra\u00dfe", "strasse"},    // full case folding
		{"cafe\u0301", "CAF\u00c9"},   // normal form and case
	} {
		if account.NameKey(pair[0]) != account.NameKey(pair[1]) {
			t.Errorf("nameKey(%q) != nameKey(%q)", pair[0], pair[1])
		}
	}
	if account.NameKey("\u0430da") == account.NameKey("ada") {
		t.Error("a Cyrillic look-alike folded to the Latin name; the key is not meant to do that")
	}
}

// A new name that folds to an existing one is taken, whether the existing
// one was stored before 2.1.1 in a look-alike form or is the plain name.
// Sign-in matches the same way, with the exact name winning.
func TestLookAlikeNamesAreTakenAndSignIn(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleViewer)
	for _, n := range []string{"\uff41\uff44\uff41", "ADA", "\uff21da"} {
		if err := r.m.CreateUser(ctx, "seed", n, "synthetic-pass-2", account.RoleViewer); !errors.Is(err, account.ErrUserExists) {
			t.Errorf("CreateUser(%q) = %v, want ErrUserExists", n, err)
		}
	}
	// A legacy name with a ligature, stored as it was.
	hash, _ := bcrypt.GenerateFromPassword([]byte("synthetic-pass-1"), bcrypt.MinCost)
	if _, err := r.st.CreateUser(ctx, account.User{Username: "\ufb01nn", Role: account.RoleViewer, PasswordHash: string(hash)}); err != nil {
		t.Fatal(err)
	}
	if err := r.m.CreateUser(ctx, "seed", "finn", "synthetic-pass-2", account.RoleViewer); !errors.Is(err, account.ErrUserExists) {
		t.Errorf("finn beside a stored \ufb01nn = %v, want ErrUserExists", err)
	}
	for _, n := range []string{"\ufb01nn", "finn", "FINN", "\uff21DA", "ada"} {
		if res, err := r.m.SignIn(ctx, n, "synthetic-pass-1"); err != nil || res.Token == "" {
			t.Errorf("SignIn(%q) = %v, want a session", n, err)
		}
	}
}

// When a name matches several older accounts only by folding, the password
// decides (2.1.1 item 5): the one account it is right for signs in, none
// is a plain wrong password, and the ambiguity is told only when it is right
// for more than one. Every sign-in makes the same number of password checks
// (the largest number of accounts any name matches), so neither the answer
// nor the time says a pair exists.
func TestAmbiguousNameIsDecidedByThePassword(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	mk := func(name, pw string) {
		t.Helper()
		hash, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
		if _, err := r.st.CreateUser(ctx, account.User{Username: name, Role: account.RoleViewer, PasswordHash: string(hash)}); err != nil {
			t.Fatal(err)
		}
	}
	mk("r\u00e9mi", "synthetic-pass-a")
	mk("R\u00c9MI", "synthetic-pass-b")
	mk("noor", "synthetic-pass-n")
	mk("t\u00e9a", "synthetic-pass-t")
	mk("T\u00c9A", "synthetic-pass-t")

	var checks int
	defer account.CountPasswordChecks(&checks)()
	try := func(name, pw string) (account.SignInResult, error) {
		t.Helper()
		checks = 0
		res, err := r.m.SignIn(ctx, name, pw)
		if checks != 2 {
			t.Errorf("SignIn(%q) made %d password checks, want 2 for every name", name, checks)
		}
		return res, err
	}
	if res, err := try("re\u0301mi", "synthetic-pass-b"); err != nil || res.User.Username != "R\u00c9MI" {
		t.Errorf("folded name, password of one account = %+v, %v; want R\u00c9MI signed in", res.User, err)
	}
	if res, err := try("Re\u0301mi", "synthetic-pass-a"); err != nil || res.User.Username != "r\u00e9mi" {
		t.Errorf("folded name, password of the other = %+v, %v; want r\u00e9mi signed in", res.User, err)
	}
	if _, err := try("re\u0301mi", "synthetic-wrong"); !errors.Is(err, account.ErrInvalidCredentials) || errors.Is(err, account.ErrAmbiguousName) {
		t.Errorf("folded name, wrong password = %v, want a plain ErrInvalidCredentials", err)
	}
	if _, err := try("te\u0301a", "synthetic-pass-t"); !errors.Is(err, account.ErrAmbiguousName) {
		t.Errorf("password right for both = %v, want ErrAmbiguousName", err)
	}
	if _, err := try("noor", "synthetic-pass-n"); err != nil {
		t.Errorf("plain name: %v", err)
	}
	if _, err := try("nobody", "synthetic-pass-n"); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("unknown name: %v", err)
	}
	if _, err := try("r\u00e9mi", "synthetic-pass-a"); err != nil {
		t.Errorf("exact name: %v", err)
	}
	entries, err := r.st.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == "login.ambiguous_name" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("ambiguous audit entries = %d, want 1", n)
	}
}

// flag is the subdivision flag for code: the black flag, code spelled in
// tag characters, and the cancel tag. It spells any ASCII, so a test can
// build malformed flags too.
func flag(code string) string {
	var b strings.Builder
	b.WriteRune('\U0001f3f4')
	for _, c := range code {
		b.WriteRune(0xe0000 + c)
	}
	b.WriteRune('\U000e007f')
	return b.String()
}

// A flag's tags must spell a subdivision code (2.1.3 item 4): two letters
// of region, then one to four letters or digits, so three to six tags.
func TestCleanUsernameSubdivisionFlagShape(t *testing.T) {
	for _, code := range []string{"gbeng", "gbsct", "gbwls", "usca", "fr75", "gbe", "abc123"} {
		if _, err := account.CleanUsername("ada " + flag(code)); err != nil {
			t.Errorf("flag %q: %v, want it kept", code, err)
		}
	}
	for _, code := range []string{"g", "gb", "gbengxy", "gbengxyz", "1beng", "g1eng", "12345", "gB", "gbEng", "gb-en"} {
		if _, err := account.CleanUsername("ada " + flag(code)); !errors.Is(err, account.ErrUsernameChars) {
			t.Errorf("flag %q: %v, want ErrUsernameChars", code, err)
		}
	}
}

// A name stored under the 2.1.2 rule, with a flag of seven tags, still signs
// in and keeps its name through a role change; and a new name that differs
// from it only in the flag is taken.
func TestLegacyFlagNameKeepsWorking(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "root", account.RoleAdmin)
	legacy := "ada " + flag("gbengxy")
	if _, err := account.CleanUsername(legacy); err == nil {
		t.Fatal("a seven-tag flag is still accepted for new names")
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("synthetic-pass-1"), bcrypt.MinCost)
	id, err := r.st.CreateUser(ctx, account.User{Username: legacy, Role: account.RoleViewer, PasswordHash: string(hash)})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := r.m.SignIn(ctx, legacy, "synthetic-pass-1"); err != nil || res.User.Username != legacy {
		t.Errorf("SignIn(legacy) = %+v, %v; want the stored account", res.User, err)
	}
	if err := r.m.UpdateUser(ctx, "root", id, legacy, account.RoleOperator, ""); err != nil {
		t.Errorf("role change keeping the legacy name: %v", err)
	}
	for _, n := range []string{"ada " + flag("gbeng"), "ada \U0001f3f4"} {
		if err := r.m.CreateUser(ctx, "root", n, "synthetic-pass-2", account.RoleViewer); !errors.Is(err, account.ErrUserExists) {
			t.Errorf("CreateUser(%q) beside the legacy name = %v, want ErrUserExists", n, err)
		}
	}
}
