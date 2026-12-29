package devicelist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/breed007/Tessera/internal/redact"
)

// FileName is the cached copy's name in the data directory.
const FileName = "unifi-device-list.json"

// Refresh cadence: the list is fetched when the cached copy is older than
// MaxAge, checked every CheckEvery, so at most once a week while it succeeds
// and at most once a day while it fails.
const (
	MaxAge     = 7 * 24 * time.Hour
	CheckEvery = 24 * time.Hour
	fetchLimit = 60 * time.Second
)

// Source keeps the downloaded list: the cached copy at Path, refreshed from
// URL. Only an operator's opt-in creates one (see app).
type Source struct {
	URL    string
	Path   string
	Client *http.Client // nil: a client with TLS verification and a timeout
	Max    int64        // 0: MaxBytes
	Now    func() time.Time
	Log    *slog.Logger
	Check  func() error // nil, or run before saving: an error means the directory may not be written
}

// NewSource is the production source: Ubiquiti's URL, cached in dataDir.
func NewSource(dataDir string, log *slog.Logger) *Source {
	return &Source{URL: URL, Path: filepath.Join(dataDir, FileName), Client: publicClient(), Log: log}
}

func (s *Source) max() int64 {
	if s.Max > 0 {
		return s.Max
	}
	return MaxBytes
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// client is the HTTP client for one download. Whatever the base client, a
// redirect is followed only to the same scheme and host as the URL, so the
// list cannot be steered to plain HTTP or to another server.
func (s *Source) client() *http.Client {
	base := s.Client
	if base == nil {
		base = &http.Client{Timeout: fetchLimit}
	}
	c := *base
	orig, _ := url.Parse(s.URL)
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if orig == nil || req.URL.Scheme != orig.Scheme || !strings.EqualFold(req.URL.Host, orig.Host) {
			return errors.New("refused a redirect to another scheme or host")
		}
		return nil
	}
	return &c
}

// publicClient is the production client: TLS verified (the default), a
// timeout, the standard proxy environment (HTTPS_PROXY, NO_PROXY), and a
// dialer that refuses loopback, private, link-local, multicast and
// unspecified addresses, so the download can only reach a public server
// whatever the name resolves to.
func publicClient() *http.Client {
	return guardedClient(func(u *url.URL) (*url.URL, error) {
		return http.ProxyFromEnvironment(&http.Request{URL: u})
	})
}

// guardedClient builds the download client around proxy (nil: none).
//
// A proxy is often on the local network, and through one Tessera never
// dials the list's server itself, so the public-only guard cannot apply to
// that hop. The rule is: the one connection the guard lets through to a
// non-public address is to a proxy the environment names, at the address
// it names; every other dial, including a direct one for a host NO_PROXY
// exempts, must reach a public address. Through the proxy, TLS still
// verifies the list's server (the proxy only relays the tunnel), and
// redirects still stay on the list's host, so a proxy cannot substitute
// another source.
func guardedClient(proxy func(*url.URL) (*url.URL, error)) *http.Client {
	guarded := &net.Dialer{Timeout: 15 * time.Second, Control: publicOnly}
	plain := &net.Dialer{Timeout: 15 * time.Second}
	var named sync.Map // proxy host:port the environment named
	tr := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if proxy == nil {
				return nil, nil
			}
			u, err := proxy(req.URL)
			if err != nil || u == nil {
				return u, err
			}
			addr, err := proxyAddr(u)
			if err != nil {
				return nil, err
			}
			named.Store(addr, true)
			return u, nil
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, ok := named.Load(addr); ok {
				return plain.DialContext(ctx, network, addr)
			}
			return guarded.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second, ForceAttemptHTTP2: true,
	}
	return &http.Client{Timeout: fetchLimit, Transport: tr}
}

// proxyAddr is the host:port the transport dials for proxy u, with the
// scheme's default port when u has none.
func proxyAddr(u *url.URL) (string, error) {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			return "", fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
		}
	}
	if u.Hostname() == "" {
		return "", errors.New("the proxy has no host")
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// nonPublic is every special-purpose block in the IANA IPv4 and IPv6
// special-purpose address registries that is not globally reachable, plus
// the documentation, benchmarking, translation and 6to4 blocks, the
// deprecated site-local block (fec0::/10) and the deprecated IPv4-compatible
// block (::/96, which holds :: and ::1): nothing a public CDN answers from.
var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// publicOnly is a net.Dialer Control that refuses any non-public address.
// It sees the address actually dialed, so a name that resolves somewhere
// private is refused too.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return errors.New("refusing to dial a non-address")
	}
	ip = ip.Unmap().WithZone("")
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return errors.New("refusing to download from a non-public address")
		}
	}
	return nil
}

// LoadCached reads the cached copy, if any, and makes it the list in use.
// A missing copy is not an error; a damaged one is reported and left alone,
// and the next refresh replaces it.
func (s *Source) LoadCached() error {
	f, err := os.Open(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("devicelist: open the cached copy: %w", err)
	}
	defer f.Close()
	l, err := Parse(f, s.max())
	if err != nil {
		return fmt.Errorf("devicelist: the cached copy: %w", err)
	}
	Use(l)
	return nil
}

// stale reports whether the cached copy is missing or older than MaxAge.
func (s *Source) stale() bool {
	fi, err := os.Stat(s.Path)
	if err != nil {
		return true
	}
	age := s.now().Sub(fi.ModTime())
	// A copy dated in the future (a clock that jumped back, a restored
	// file) is treated as stale rather than trusted for ever.
	return age < 0 || age >= MaxAge
}

// Refresh downloads the list when the cached copy is stale. A download that
// fails, is too large or is not a list changes nothing: the last good copy
// stays on disk and in use. Errors never quote the URL.
func (s *Source) Refresh(ctx context.Context) (fetched bool, err error) {
	if !s.stale() && Active() != nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, fetchLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return false, errors.New("devicelist: the download address is not valid")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client().Do(req)
	if err != nil {
		// The client's error quotes the URL; keep only what went wrong.
		inner := errors.Unwrap(err)
		if inner == nil {
			inner = err
		}
		var op *net.OpError
		if errors.As(inner, &op) && op.Err != nil {
			inner = op.Err // "connection refused", without the address
		}
		return false, redact.Error(fmt.Errorf("devicelist: download: %w", inner))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("devicelist: download: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, s.max()+1))
	if err != nil {
		return false, redact.Error(fmt.Errorf("devicelist: download: %w", err))
	}
	l, err := Parse(bytes.NewReader(raw), s.max())
	if err != nil {
		return false, err
	}
	if s.Check != nil {
		if err := s.Check(); err != nil {
			return false, err
		}
	}
	if err := writeAtomic(s.Path, raw); err != nil {
		return false, err
	}
	Use(l)
	return true, nil
}

// Run loads the cached copy and keeps it fresh until ctx ends.
func (s *Source) Run(ctx context.Context) {
	log := s.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := s.LoadCached(); err != nil {
		log.Warn("unifi device list: could not read the cached copy; downloading a new one", "err", err)
	}
	check := func() {
		if fetched, err := s.Refresh(ctx); err != nil {
			log.Warn("unifi device list: refresh failed; keeping the last good copy", "err", err, "have_copy", Active() != nil)
		} else if fetched {
			log.Info("unifi device list: downloaded", "models", Active().Len())
		}
	}
	check()
	t := time.NewTicker(CheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check()
		}
	}
}

// Disable is the download turned off: no list in use, and the cached copy,
// which is Ubiquiti's data, removed from the data directory.
func Disable(dataDir string) error {
	Use(nil)
	err := os.Remove(filepath.Join(dataDir, FileName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("devicelist: remove the cached copy: %w", err)
	}
	return nil
}

// writeAtomic replaces path with data, so a crash leaves the old copy or the
// new one, never half of either.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".devicelist-*")
	if err != nil {
		return fmt.Errorf("devicelist: save: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("devicelist: save: %w", err)
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return fmt.Errorf("devicelist: save: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("devicelist: save: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("devicelist: save: %w", err)
	}
	return nil
}
