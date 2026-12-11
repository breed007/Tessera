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
