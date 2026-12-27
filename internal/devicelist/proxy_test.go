package devicelist

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// connectProxy is a local HTTPS proxy: it answers CONNECT by relaying the
// tunnel, and counts the tunnels it opened.
func connectProxy(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		n.Add(1)
		w.WriteHeader(http.StatusOK)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			up.Close()
			return
		}
		go func() { _, _ = io.Copy(up, conn); up.Close() }()
		go func() { _, _ = io.Copy(conn, up); conn.Close() }()
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// The download goes through a proxy the environment names, even one on a
// loopback or private address, and TLS still verifies the list's server.
// Without a proxy, or for a host the proxy settings exempt, the dial is
// direct and the public-only guard refuses the local server as before.
func TestProxyIsTheOnlyNonPublicHop(t *testing.T) {
	list := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(fixture)) }))
	t.Cleanup(list.Close)
	proxy, tunnels := connectProxy(t)
	proxyURL, _ := url.Parse(proxy.URL)

	source := func(pf func(*url.URL) (*url.URL, error)) *Source {
		t.Cleanup(func() { Use(nil) })
		Use(nil)
		c := guardedClient(pf)
		c.Transport.(*http.Transport).TLSClientConfig = list.Client().Transport.(*http.Transport).TLSClientConfig
		return &Source{URL: list.URL + "/public.json", Path: filepath.Join(t.TempDir(), FileName), Client: c}
	}
	viaProxy := func(*url.URL) (*url.URL, error) { return proxyURL, nil }
	direct := func(*url.URL) (*url.URL, error) { return nil, nil }

	if _, err := source(viaProxy).Refresh(context.Background()); err != nil || Active() == nil {
		t.Fatalf("download through the named proxy failed: %v", err)
	}
	if tunnels.Load() != 1 {
		t.Errorf("proxy opened %d tunnels, want 1", tunnels.Load())
	}
	for name, pf := range map[string]func(*url.URL) (*url.URL, error){"no proxy": nil, "exempted host": direct} {
		if _, err := source(pf).Refresh(context.Background()); err == nil || Active() != nil {
			t.Errorf("%s: a direct download from a loopback server was allowed", name)
		}
	}
	if tunnels.Load() != 1 {
		t.Errorf("a direct download went through the proxy")
	}

	// A proxy that does not verify as the list's server is refused by TLS:
	// with the default roots, the test server's certificate is untrusted.
	s := source(viaProxy)
	s.Client.Transport.(*http.Transport).TLSClientConfig = nil
	if _, err := s.Refresh(context.Background()); err == nil {
		t.Error("an unverified server was accepted through the proxy")
	}
}

func TestProxyAddr(t *testing.T) {
	for raw, want := range map[string]string{
		"http://proxy.example":        "proxy.example:80",
		"https://proxy.example":       "proxy.example:443",
		"socks5://192.0.2.8":          "192.0.2.8:1080",
		"http://192.0.2.8:3128":       "192.0.2.8:3128",
		"http://[2001:db8::8]:3128":   "[2001:db8::8]:3128",
		"http://user:pw@192.0.2.8:81": "192.0.2.8:81",
	} {
		u, _ := url.Parse(raw)
		if got, err := proxyAddr(u); err != nil || got != want {
			t.Errorf("proxyAddr(%s) = %q, %v; want %q", raw, got, err, want)
		}
	}
	u, _ := url.Parse("ftp://proxy.example")
	if _, err := proxyAddr(u); err == nil {
		t.Error("an unsupported proxy scheme was accepted")
	}
}
