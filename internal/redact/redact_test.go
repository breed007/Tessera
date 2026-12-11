package redact

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`Get "http://198.51.100.7:5380/api/zones/list?token=ZZSECRET": dial tcp 198.51.100.7:5380: connect: connection refused`,
			`Get "http://198.51.100.7:5380/api/zones/list?token=redacted": dial tcp 198.51.100.7:5380: connect: connection refused`},
		{`Get "https://admin:hunter2@dns.example.test/api/config?sid=AB12&x=1#frag": EOF`,
			`Get "https://dns.example.test/api/config?sid=redacted&x=redacted": EOF`},
		{`Post http://user@192.0.2.5/api/v2/combinations/interrogate?key=K1: timeout`,
			`Post http://192.0.2.5/api/v2/combinations/interrogate?key=redacted: timeout`},
		{`GET http://192.0.2.9/x?BARESECRET failed`, `GET http://192.0.2.9/x?redacted failed`},
		{`read /var/lib/misc/dnsmasq.leases: no such file or directory`, `read /var/lib/misc/dnsmasq.leases: no such file or directory`},
		{`no url here`, `no url here`},
		// A space inside a quoted URL's query value or userinfo.
		{`Get "http://192.0.2.9/api?token=ZZ S": EOF`, `Get "http://192.0.2.9/api?token=redacted": EOF`},
		{`parse "http://user:pa ZZS@192.0.2.9/": invalid`, `parse "http://192.0.2.9/": invalid`},
		{`Get "http://192.0.2.9/a?token=ZZS` + "　" + `x": EOF`, `Get "http://192.0.2.9/a?token=redacted": EOF`},
		// Path parameters and ";" separators.
		{`Get "http://192.0.2.9/a;token=ZZS": EOF`, `Get "http://192.0.2.9/a;token=redacted": EOF`},
		{`Get "http://192.0.2.9/a?x=1;token=ZZS": EOF`, `Get "http://192.0.2.9/a?x=redacted;token=redacted": EOF`},
		// One slash, and an IPv6 zone.
		{`Get "http:/192.0.2.9/a?token=ZZS"`, `Get "http:/192.0.2.9/a?token=redacted"`},
		{`Get "http://[fe80::1%25eth0]:5380/a?token=ZZS": EOF`, `Get "http://[fe80::1%25eth0]:5380/a?token=redacted": EOF`},
		// Secret names outside a URL.
		{`token: ZZS rejected`, `token: redacted rejected`},
		{`login failed: password=hunter2`, `login failed: password=redacted`},
		{`bad apikey K9x7Q2`, `bad apikey redacted`},
		{`{"api_key":"ZZS","ok":false}`, `{"api_key":redacted,"ok":false}`},
		{`Authorization: Bearer abcdef`, `Authorization: Bearer redacted`},
		// Ordinary words after a secret's name stay readable.
		{`the token is invalid`, `the token is invalid`},
		{`HTTP 401: invalid token`, `HTTP 401: invalid token`},
		// Path segments and host labels cannot be told from a secret.
		{`Get "http://192.0.2.9/ZZS/x": EOF`, `Get "http://192.0.2.9/ZZS/x": EOF`},
		{`two: http://a.example.test/?t=1 and https://u:p@b.example.test`, `two: http://a.example.test/?t=redacted and https://b.example.test`},
	} {
		if got := Text(c.in); got != c.want {
			t.Errorf("Text(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestError(t *testing.T) {
	if Error(nil) != nil {
		t.Error("nil must stay nil")
	}
	plain := errors.New("HTTP 500")
	if Error(plain) != plain {
		t.Error("an error with nothing to redact is returned as it is")
	}
	raw := fmt.Errorf(`Get "http://192.0.2.1/?token=ZZSECRET": %w`, context.Canceled)
	got := Error(raw)
	if strings.Contains(fmt.Sprintf("%v %+v %s", got, got, got), "ZZSECRET") {
		t.Errorf("secret survives formatting: %v", got)
	}
	if !errors.Is(got, context.Canceled) {
		t.Error("errors.Is must still see a canceled context")
	}
	if errors.Unwrap(got) != nil {
		t.Error("the original must not be reachable by unwrapping")
	}
}

// Credentials in the forms the controllers and protocols use.
func TestTextHeadersCookiesAndEncodings(t *testing.T) {
	for _, in := range []string{
		`{"token":"ab\"ZZSECRET"}`,
		`{"password":"a\\\"b ZZSECRET"}`,
		`Authorization: Basic ZZSECRETdXNlcjpwYXNz`,
		`authorization: digest ZZSECRET`,
		`Cookie: PVEAuthCookie=PVE:root@pam:ZZSECRET`,
		`CSRFPreventionToken: ZZSECRET`,
		`csrf_token=ZZSECRET`,
		`unifises=ZZSECRET`,
		`token%3DZZSECRET`,
		`token%3aZZSECRET`,
		`community=ZZSECRET`,
		`private key: ZZSECRET`,
		`private_key=ZZSECRET`,
		`token: ZZSECRET rejected`,
		`ticket: Ticket2026Q4 renewed`,
		`password=hunter rejected`,
		`dial tcp token:4433ZZSECRET`,
		// A person picks a password, community or key, so any word can be one.
		`password: zzsecret two`,
		`community: zzsecret was refused`,
		`api_key: zzsecret cafe`,
		`private key: zzsecret def`,
		`passphrase: zzsecret now`,
		`password: (zzsecret2)`,
		`password: (zzsecret2 is wrong)`,
		// Too long to be a word.
		`token: zzsecretabcdefghijklmnopqrstuvwx is invalid`,
	} {
		if out := Text(in); strings.Contains(strings.ToLower(out), "zzsecret") || strings.Contains(out, "Ticket2026Q4") || strings.Contains(out, "hunter") {
			t.Errorf("Text(%q) = %q, still holds the secret", in, out)
		}
	}
}

// Ordinary error text that only looks like a named secret stays readable.
func TestTextLeavesErrorsReadable(t *testing.T) {
	for _, in := range []string{
		"proxmox: decode ticket: invalid character 'x' looking for beginning of value",
		"dial tcp token:443: connect: connection refused",
		"dial tcp token:443",
		"sid 5 of 12 done",
		"password: (none set)",
		"the token is invalid",
		"basic auth failed",
		"community string not set",
	} {
		if out := Text(in); out != in {
			t.Errorf("Text(%q) = %q, want it unchanged", in, out)
		}
	}
}
