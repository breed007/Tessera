package active

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// serveHEAD answers one HEAD request on the server side of a pipe with resp,
// written in two segments so a single Read cannot see the whole header block.
func serveHEAD(t *testing.T, srv net.Conn, resp string) {
	t.Helper()
	go func() {
		defer srv.Close()
		br := bufio.NewReader(srv)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		half := strings.Index(resp, "\r\n") + 2
		_, _ = srv.Write([]byte(resp[:half]))
		time.Sleep(10 * time.Millisecond)
		_, _ = srv.Write([]byte(resp[half:]))
	}()
}

// Through 1.1.2 an HTTP banner was the status line, which names no product, so
// every banner rule keyed on a web server's name was unreachable.
func TestHTTPBannerIsTheServerHeader(t *testing.T) {
	cases := []struct{ name, resp, want string }{
		{"server header after other headers",
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nServer: Microsoft-IIS/10.0\r\nDate: Tue, 08 Dec 2026 12:00:00 GMT\r\n\r\n",
			"Microsoft-IIS/10.0"},
		{"lower-case header name",
			"HTTP/1.0 401 Unauthorized\r\nserver: Mikrotik HttpProxy\r\n\r\n",
			"Mikrotik HttpProxy"},
		// Refusals: a status line alone is not a banner.
		{"no server header", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", ""},
		// Something that is not HTTP keeps what it volunteered.
		{"not http", "220 example FTP ready\r\nmore\r\n", "220 example FTP ready"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv := net.Pipe()
			defer cli.Close()
			serveHEAD(t, srv, tc.resp)
			if got := grabBanner(cli, 80, time.Second); got != tc.want {
				t.Errorf("banner = %q, want %q", got, tc.want)
			}
		})
	}
}

// A header block that never ends is cut at the cap instead of buffered whole.
func TestHTTPBannerCapsHeaderRead(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	go func() {
		defer srv.Close()
		buf := make([]byte, 256)
		_, _ = srv.Read(buf)
		_, _ = srv.Write([]byte("HTTP/1.1 200 OK\r\n"))
		pad := "X-Pad: " + strings.Repeat("a", 1000) + "\r\n"
		for i := 0; i < 10; i++ {
			if _, err := srv.Write([]byte(pad)); err != nil {
				return
			}
		}
	}()
	if got := grabBanner(cli, 80, time.Second); got != "" {
		t.Errorf("banner = %q, want empty (no Server header within the cap)", got)
	}
}
