package api

import (
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxJSONBody caps every API request body except the two uploads that need more.
// The largest legitimate JSON body is a custom icon (256 KB of SVG plus JSON
// escaping); without a cap, one unauthenticated request can hold a gigabyte.
const maxJSONBody = 1 << 20 // 1 MiB

// limitBody caps request bodies. The restore upload applies its own, larger cap.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.URL.Path != "/api/restore" {
			r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin rejects state-changing requests a browser sent from another origin.
//
// The session cookie is SameSite=Lax, which stops cross-SITE posts but not
// same-site ones — and on a LAN "same site" covers every other service on a
// sibling hostname or another port of the same address. Browsers attach Origin
// to every cross-origin POST, including the no-preflight form and text/plain
// kinds, so comparing it to the host we were addressed as closes that gap.
//
// Requests without an Origin header are not from a browser page (curl, scripts,
// API-token consumers) and cannot ride a victim's cookie, so they pass.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unsafeMethod(r.Method) {
			// Sec-Fetch-Site is set by the browser and cannot be forged by page
			// script. Where it is present (secure contexts) it is the better
			// witness: it stays correct behind a proxy that rewrites Host.
			site := r.Header.Get("Sec-Fetch-Site")
			origin := r.Header.Get("Origin")
			if site != "same-origin" && origin != "" && !originMatchesHost(origin, r) {
				writeErr(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func unsafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// originMatchesHost reports whether the Origin header names the host this
// request was addressed to. X-Forwarded-Host is honored for reverse proxies that
// rewrite Host; a cross-origin page cannot set it without a preflight, which
// this API never grants.
func originMatchesHost(origin string, r *http.Request) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false // includes the opaque "null" origin
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" && strings.EqualFold(u.Host, fwd) {
		return true
	}
	return false
}

// loginThrottle slows password guessing: after loginFreeFailures consecutive
// failures from one client address, each further failure doubles a lockout, up
// to loginMaxLockout. A success clears the record. Each bcrypt check costs tens
// of milliseconds of CPU, so this also keeps a login flood from pinning a small
// host.
//
// The record lives in memory only, so restarting Tessera clears it.
type loginThrottle struct {
	mu      sync.Mutex
	now     func() time.Time
	max     time.Duration // longest lockout
	clients map[string]*loginRecord
}

type loginRecord struct {
	failures int
	until    time.Time // locked out until
	prev     time.Time // until before the latest counted attempt, for refund
	last     time.Time
}

const (
	loginFreeFailures = 5
	loginBaseLockout  = 2 * time.Second
	loginMaxLockout   = 5 * time.Minute
	loginForgetAfter  = 30 * time.Minute
	loginMaxClients   = 4096
)

func newLoginThrottle() *loginThrottle {
	return &loginThrottle{now: time.Now, max: loginMaxLockout, clients: make(map[string]*loginRecord)}
}

// setupMaxLockout caps the lockout for wrong first-run setup tokens. Behind
// a reverse proxy every client shares one address, so a guesser locks out
// the operator too; a minute keeps that short while the 128-bit token stays
// out of reach of guessing. A restart clears it at once.
const setupMaxLockout = time.Minute

func newSetupThrottle() *loginThrottle {
	t := newLoginThrottle()
	t.max = setupMaxLockout
	return t
}

// retryAfter returns how long the client must wait before trying again, or zero
// if it may try now.
func (t *loginThrottle) retryAfter(client string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lockedFor(client, t.now())
}

// lockedFor is retryAfter for a caller holding t.mu.
func (t *loginThrottle) lockedFor(client string, now time.Time) time.Duration {
	rec, ok := t.clients[client]
	if !ok {
		return 0
	}
	if d := rec.until.Sub(now); d > 0 {
		return d
	}
	return 0
}

func (t *loginThrottle) fail(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.count(client, t.now())
}

// count records one failure. Callers hold t.mu.
func (t *loginThrottle) count(client string, now time.Time) {
	rec, ok := t.clients[client]
	if ok && now.Sub(rec.last) > loginForgetAfter {
		rec.failures = 0
	}
	if !ok {
		if len(t.clients) >= loginMaxClients {
			t.evict(now)
		}
		rec = &loginRecord{}
		t.clients[client] = rec
	}
	rec.failures++
	rec.last = now
	rec.prev = rec.until
	if over := rec.failures - loginFreeFailures; over > 0 {
		lock := t.max
		if over < 10 { // 2s << 9 already exceeds either cap
			lock = min(loginBaseLockout<<(over-1), t.max)
		}
		rec.until = now.Add(lock)
	}
}

// refund takes back one attempt counted by reserve that turned out not to
// be a guess: a right password that goes on to a second step, or a request
// that failed for a reason of its own.
func (t *loginThrottle) refund(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec, ok := t.clients[client]
	if !ok || rec.failures == 0 {
		return
	}
	rec.failures--
	rec.until = rec.prev
	if rec.failures <= loginFreeFailures {
		rec.until = time.Time{}
	}
}

func (t *loginThrottle) succeed(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.clients, client)
}

// evict makes room: idle records go first, then, if every record is live,
// the oldest unlocked ones and only after them the oldest locked ones, down
// to three quarters of the cap. Clearing the table outright would let
// anyone who can fill it reset every lockout. Callers hold t.mu.
func (t *loginThrottle) evict(now time.Time) {
	for k, rec := range t.clients {
		if now.Sub(rec.last) > loginForgetAfter && !rec.until.After(now) {
			delete(t.clients, k)
		}
	}
	if len(t.clients) < loginMaxClients {
		return
	}
	keys := make([]string, 0, len(t.clients))
	for k := range t.clients {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := t.clients[keys[i]], t.clients[keys[j]]
		if la, lb := a.until.After(now), b.until.After(now); la != lb {
			return !la
		}
		return a.last.Before(b.last)
	})
	for _, k := range keys[:len(keys)-loginMaxClients*3/4] {
		delete(t.clients, k)
	}
}

// throttleKey is one key in one throttle table.
type throttleKey struct {
	t   *loginThrottle
	key string
}

// reserve checks every key and, when none is locked out, counts an attempt
// against each, all under the tables' locks. Checking first and recording
// the failure after the answer let a parallel burst slip many guesses into
// one window; reserving first means each guess is counted before it is
// judged. It returns how long to wait when a key is locked out, and then
// counts nothing. The tables must be distinct.
func reserve(keys ...throttleKey) time.Duration {
	for _, k := range keys {
		k.t.mu.Lock()
	}
	defer func() {
		for i := len(keys) - 1; i >= 0; i-- {
			keys[i].t.mu.Unlock()
		}
	}()
	var wait time.Duration
	for _, k := range keys {
		wait = max(wait, k.t.lockedFor(k.key, k.t.now()))
	}
	if wait > 0 {
		return wait
	}
	for _, k := range keys {
		k.t.count(k.key, k.t.now())
	}
	return 0
}

// clientAddr is the peer address without its port. Forwarding headers are
// ignored on purpose: they are attacker-controlled, and honoring them would let
// a guesser reset its own throttle. Behind a reverse proxy every client shares
// the proxy's address, which throttles guessing as a whole — the safe direction.
func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
