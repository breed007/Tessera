package active

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"time"
)

// tcpResult is the outcome of a single TCP connect probe.
type tcpResult struct {
	open    bool   // the connection established → port is listening
	refused bool   // RST received → host is alive but the port is closed
	banner  string // optional, sanitized, single-line service banner
	silent  bool   // the banner grab ran where a service must answer, and got zero bytes
}

// alive reports whether the probe proves the host is up (open or refused both do;
// a timeout proves nothing — the host may be down or filtered).
func (r tcpResult) alive() bool { return r.open || r.refused }

// httpPorts are the plaintext-HTTP ports where a HEAD request elicits a useful
// Server banner. TLS ports are deliberately excluded (a plaintext read won't
// complete a TLS handshake) — those still yield open_port, just no banner.
var httpPorts = map[int]bool{80: true, 8080: true, 8000: true, 8008: true, 81: true}

// probeTCP performs a CONNECT-only probe (§4.2 / §8: no raw or SYN sockets). On
// connect it optionally grabs a light banner: a HEAD request for plaintext HTTP
// ports, otherwise whatever the server volunteers on connect (SSH/SMTP/etc).
// The sender pins the source address to the management interface and refuses
// excluded destinations.
func probeTCP(ctx context.Context, s *sender, ip string, port int, connectTimeout, bannerTimeout time.Duration) tcpResult {
	conn, err := s.dial(ctx, "tcp", ip, port, connectTimeout)
	if err != nil {
		return tcpResult{refused: errors.Is(err, syscall.ECONNREFUSED)}
	}
	defer conn.Close()

	res := tcpResult{open: true}
	if bannerTimeout > 0 {
		var silent bool
		res.banner, silent = readBanner(conn, port, bannerTimeout)
		res.silent = silent && answerExpected(port)
	}
	return res
}

// answerExpected reports whether a real service on port must send bytes in
// the banner exchange: an SSH server sends its identification string first
// (RFC 4253 §4.2), and an HTTP server answers the HEAD Tessera sends. Silence
// anywhere else (TLS, SMB, RDP) is what a healthy service does.
func answerExpected(port int) bool { return port == 22 || httpPorts[port] }

// grabBanner reads a short, sanitized banner. Best-effort: any read error or
// timeout simply yields no banner.
func grabBanner(conn net.Conn, port int, timeout time.Duration) string {
	b, _ := readBanner(conn, port, timeout)
	return b
}

// readBanner is grabBanner that also reports whether the peer sent nothing at
// all, which is different from sending something with no usable banner in it
// (an HTTP response without a Server header).
func readBanner(conn net.Conn, port int, timeout time.Duration) (banner string, silent bool) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if httpPorts[port] {
		// A minimal HEAD request; only the response headers come back.
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: tessera.local\r\n\r\n"))
		raw := readHeaders(conn)
		return httpBanner(raw), len(raw) == 0
	}
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return "", true
	}
	return sanitizeBanner(buf[:n]), false
}

// maxHTTPHeaderBytes caps how much of a HEAD response is read. The Server header
// normally sits in the first few hundred bytes; a device that sends kilobytes of
// cookies and policy headers first does not get to make the prober buffer them.
const maxHTTPHeaderBytes = 4096

// readHeaders reads until the blank line that ends an HTTP header block, the
// cap, or the deadline, whichever comes first. One Read is not enough: a server
// may write the status line and the headers in separate segments.
func readHeaders(conn net.Conn) []byte {
	var out []byte
	buf := make([]byte, 1024)
	for len(out) < maxHTTPHeaderBytes {
		n, err := conn.Read(buf)
		out = append(out, buf[:n]...)
		if strings.Contains(string(out), "\r\n\r\n") || strings.Contains(string(out), "\n\n") || err != nil {
			break
		}
	}
	if len(out) > maxHTTPHeaderBytes {
		out = out[:maxHTTPHeaderBytes]
	}
	return out
}

// httpBanner reduces an HTTP response to its Server header.
//
// The status line ("HTTP/1.1 200 OK") says nothing about what answered, so a
// banner built from it could never satisfy a banner rule: through 1.1.2 the
// IIS, OpenWrt, RouterOS and Darwin rules had no input they could match. The
// Server header is where a web server names itself (RFC 9110 §10.2.4).
//
// A response with no Server header yields no banner. A response that is not
// HTTP at all (something else listening on 8000) keeps the old behavior: its
// first line, which is whatever that service volunteered.
func httpBanner(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if !strings.HasPrefix(string(raw), "HTTP/") {
		return sanitizeBanner(raw)
	}
	head := string(raw)
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head = head[:i]
	} else if i := strings.Index(head, "\n\n"); i >= 0 {
		head = head[:i]
	}
	lines := strings.Split(head, "\n")
	for _, line := range lines[1:] { // lines[0] is the status line
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "server") {
			continue
		}
		return sanitizeBanner([]byte(strings.TrimSpace(value)))
	}
	return ""
}

// sanitizeBanner extracts the first non-empty line, keeps only printable ASCII,
// and caps the length so a hostile or chatty service can't bloat the log.
func sanitizeBanner(b []byte) string {
	line := b
	if i := indexNL(b); i >= 0 {
		line = b[:i]
	}
	var sb strings.Builder
	for _, c := range line {
		if c >= 0x20 && c <= 0x7e {
			sb.WriteByte(c)
		}
		if sb.Len() >= 200 {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

func indexNL(b []byte) int {
	for i, c := range b {
		if c == '\r' || c == '\n' {
			return i
		}
	}
	return -1
}
