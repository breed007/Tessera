// Package api serves the read API (with provenance), the manual-annotation write
// path, and — as of §M10 — multi-user auth, runtime settings, and the embedded
// UI. Static assets are public; /api/* requires a session (login) or an admin
// bearer token. Admin role is required for any write (annotate, settings, users).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/coverage"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store"
	"github.com/breed007/Tessera/internal/store/sqlite"
	"github.com/breed007/Tessera/internal/web"
)

// Options configures the API server.
type Options struct {
	ListenAddr   string
	Token        string // optional admin bearer token (automation)
	TLS          TLSOptions
	DataDir      string       // where a self-signed cert is cached
	DataDirCheck func() error // nil, or run before each write into DataDir; an error refuses the write
	DSN          string       // database file path (backup/restore)
	// RestoreOutcome is what this start did with a staged restore, nil when
	// none was staged. It is served when the status file is missing or
	// older, as it is when a full disk kept the start from saving it.
	RestoreOutcome *restorestatus.Status
	AllowInsecure  bool   // disable auth entirely (open API)
	FirstRun       bool   // no accounts yet → serve token-gated setup
	SetupToken     string // one-time first-run token
	SetupTokenFile string // deleted once setup completes

	Accounts        *account.Manager
	Settings        *settings.Service
	EffectiveConfig config.Config // current effective config (for tests + display)
	// BaseConfig is the configuration before stored settings are applied:
	// the file and the environment. Stored settings are overlaid on it to
	// read them as they stand now, so a secret cleared since the start falls
	// back to the environment's value, not the one loaded at the start. Nil
	// means EffectiveConfig.
	BaseConfig *config.Config
	Store      store.Store
	Exclusions *exclusion.Registry // shared with the prober; nil → the server loads its own
	Reconcile  func(context.Context) error
	Rescan     func(context.Context, []netip.Addr) error // on-demand active probe of explicit targets
	// ProbeReady reports whether the controller's honeypot exclusions are in
	// place (2.0 E3). Nil means always ready. Settings test buttons that send
	// probes refuse until it is true.
	ProbeReady func() bool
	Statuses   func() []collector.Status // collector connection health (UniFi, Fingerbank)
	// Coverage assembles GET /api/v1/coverage (2.0 E6). Nil serves rule
	// coverage from the store alone, with no collector health or reach.
	Coverage  func(context.Context) (coverage.Report, error)
	Dropped   func() int64 // observations dropped under backpressure (SPAN overload)
	Version   string       // marketing version (footer)
	Build     string       // build stamp YYYY.MM.DD.HH.mm (footer)
	OnRestart func()       // triggers a graceful restart to apply settings

	Log *slog.Logger
}

// TLSOptions controls HTTPS. When Enabled with no cert/key, a self-signed cert is
// generated and cached in DataDir.
type TLSOptions struct {
	Enabled  bool
	CertFile string
	KeyFile  string
}

// Server is the HTTP(S) server.
type Server struct {
	restoreOutcome *restorestatus.Status // this start's restore attempt (Options.RestoreOutcome)
	prevStatWarn   sync.Once             // the WARN for a .prev that cannot be checked, once per process
	store          store.Store
	exclusions     *exclusion.Registry
	sink           *observation.Sink
	accounts       *account.Manager
	settings       *settings.Service
	cfg            config.Config
	base           config.Config
	reconcile      func(context.Context) error
	probeReady     func() bool
	rescan         func(context.Context, []netip.Addr) error
	statuses       func() []collector.Status
	coverage       func(context.Context) (coverage.Report, error)
	dropped        func() int64
	startedAt      time.Time
	version        string
	build          string
	onRestart      func()
	token          string
	tls            TLSOptions
	dataDir        string
	dataDirCheck   func() error
	dsn            string // the database file; "" when there is none
	dbInMemory     bool   // the DSN names an in-memory database
	allowInsecure  bool
	setupToken     string
	setupFile      string
	log            *slog.Logger
	http           *http.Server
	ln             net.Listener // bound by Listen before serving

	firstRun       atomic.Bool    // unconfigured: serve token-gated setup
	logins         *loginThrottle // failed sign-ins and codes, by address
	accountLogins  *loginThrottle // failed codes and Your account proofs, by account
	setups         *loginThrottle // wrong first-run setup tokens
	restartPending atomic.Bool    // a settings change is awaiting a restart
}

// New builds the API server.
func New(opts Options) *Server {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		store:          opts.Store,
		sink:           observation.NewSink("api", opts.Store),
		accounts:       opts.Accounts,
		settings:       opts.Settings,
		cfg:            opts.EffectiveConfig,
		base:           opts.EffectiveConfig,
		reconcile:      opts.Reconcile,
		rescan:         opts.Rescan,
		probeReady:     opts.ProbeReady,
		statuses:       opts.Statuses,
		coverage:       opts.Coverage,
		dropped:        opts.Dropped,
		startedAt:      time.Now(),
		version:        opts.Version,
		build:          opts.Build,
		onRestart:      opts.OnRestart,
		token:          opts.Token,
		tls:            opts.TLS,
		dataDir:        opts.DataDir,
		dataDirCheck:   opts.DataDirCheck,
		dsn:            dbPath(opts.DSN),
		restoreOutcome: opts.RestoreOutcome,
		dbInMemory:     opts.DSN != "" && dbPath(opts.DSN) == "",
		allowInsecure:  opts.AllowInsecure,
		setupToken:     opts.SetupToken,
		setupFile:      opts.SetupTokenFile,
		log:            log,
	}
	if opts.BaseConfig != nil {
		s.base = *opts.BaseConfig
	}
	s.exclusions = opts.Exclusions
	if s.exclusions == nil && opts.Store != nil {
		// Tests and tools that build a server alone still get exclusions
		// applied, from the same table the daemon uses.
		s.exclusions = exclusion.New(opts.Store, log)
		if err := s.exclusions.Load(context.Background()); err != nil {
			log.Warn("exclusions: initial load failed", "err", err)
		}
	}
	s.firstRun.Store(opts.FirstRun)
	s.logins = newLoginThrottle()
	s.accountLogins = newLoginThrottle()
	s.setups = newSetupThrottle()
	s.http = &http.Server{
		Addr:              opts.ListenAddr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// CheckBindSecurity refuses an unauthenticated non-loopback bind (§M8/§M10).
func CheckBindSecurity(listenAddr string, authConfigured, allowInsecure bool) error {
	if authConfigured || allowInsecure || isLoopbackAddr(listenAddr) {
		return nil
	}
	return fmt.Errorf("api: refusing to bind %s without auth — run `tessera setup` to create an "+
		"admin account (api.allow_insecure: true overrides)", listenAddr)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// First-run setup (public only while unconfigured).
	mux.HandleFunc("GET /api/setup/status", s.handleSetupStatus)
	mux.HandleFunc("POST /api/setup", s.handleSetup)
	mux.HandleFunc("GET /api/setup/networks", s.handleSetupNetworks) // admin; after setup

	// Auth / identity.
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/login/code", s.handleLoginCode)
	mux.HandleFunc("POST /api/login/enroll", s.handleLoginEnroll)
	mux.HandleFunc("POST /api/login/enroll/confirm", s.handleLoginEnrollConfirm)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/me", s.handleMe)
	mux.HandleFunc("POST /api/me/password", s.handleChangePassword)
	mux.HandleFunc("POST /api/me/logout-others", s.handleLogoutOthers)
	mux.HandleFunc("PUT /api/me/preferences", s.handlePutPreferences)
	mux.HandleFunc("POST /api/me/two-step/setup", s.handleSelfTwoStepSetup)
	mux.HandleFunc("POST /api/me/two-step/confirm", s.handleSelfTwoStepConfirm)
	mux.HandleFunc("POST /api/me/two-step/disable", s.handleSelfTwoStepDisable)
	mux.HandleFunc("POST /api/me/two-step/recovery-codes", s.handleSelfRecoveryCodes)

	// Read API.
	mux.HandleFunc("GET /api/summary", s.handleSummary)
	mux.HandleFunc("GET /api/hosts", s.handleHosts)
	mux.HandleFunc("GET /api/host", s.handleHost)
	mux.HandleFunc("GET /api/subnets", s.handleSubnets)
	mux.HandleFunc("GET /api/subnet", s.handleSubnet)
	// The mosaic's address map; the CIDR's slash may be escaped or literal.
	mux.HandleFunc("GET /api/subnet/{cidr}/map", s.handleSubnetMap)
	mux.HandleFunc("GET /api/subnet/{addr}/{bits}/map", s.handleSubnetMap)
	mux.HandleFunc("GET /api/services", s.handleServices)
	mux.HandleFunc("GET /api/topology", s.handleTopology)
	mux.HandleFunc("GET /api/security", s.handleSecurity)
	mux.HandleFunc("GET /api/security/accepted", s.handleAcceptedFindings)
	mux.HandleFunc("GET /api/portmap", s.handlePortmap)
	mux.HandleFunc("GET /api/conflicts", s.handleConflicts)
	mux.HandleFunc("GET /api/new", s.handleNewDevices)
	mux.HandleFunc("GET /api/observations", s.handleObservations)
	mux.HandleFunc("GET /api/events", s.handleEvents)
	mux.HandleFunc("GET /api/events/summary", s.handleEventsSummary)
	mux.HandleFunc("POST /api/events/summary/seen", s.handleChangesSeen)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/coverage", s.handleCoverage)
	mux.HandleFunc("GET /api/corrections", s.handleCorrections)
	mux.HandleFunc("GET /api/corrections/report", s.handleCorrectionReport)
	mux.HandleFunc("GET /api/system", s.handleSystem)
	mux.HandleFunc("GET /api/version", s.handleVersion)
	mux.HandleFunc("GET /api/metrics", s.handleMetrics)
	mux.HandleFunc("GET /api/trends", s.handleTrends)
	mux.HandleFunc("GET /api/exclusions", s.handleListExclusions)

	// Export.
	mux.HandleFunc("GET /api/exports", s.handleExportList)
	mux.HandleFunc("GET /api/export/{name}", s.handleExport)

	// Annotation (admin).
	mux.HandleFunc("POST /api/host/annotate", s.handleAnnotate)
	mux.HandleFunc("POST /api/address/reserve", s.handleReserve)
	mux.HandleFunc("POST /api/host/rescan", s.handleRescanHost)
	mux.HandleFunc("POST /api/host/forget", s.handleForgetHost)
	mux.HandleFunc("POST /api/host/delete-artifact", s.handleDeleteArtifact)
	mux.HandleFunc("POST /api/host/merge", s.handleMergeHosts)
	mux.HandleFunc("POST /api/host/unmerge", s.handleUnmergeHost)
	mux.HandleFunc("POST /api/host/create", s.handleCreateHost)
	mux.HandleFunc("POST /api/hosts/bulk", s.handleBulk)
	mux.HandleFunc("POST /api/subnet/create", s.handleCreateSubnet)
	mux.HandleFunc("POST /api/subnet/rescan", s.handleRescanSubnet)
	mux.HandleFunc("POST /api/conflict/resolve", s.handleResolveConflict)
	mux.HandleFunc("POST /api/conflict/reopen", s.handleReopenConflict)
	mux.HandleFunc("POST /api/conflict/precedence", s.handleSetPrecedence)
	mux.HandleFunc("POST /api/security/suppress", s.handleSuppressFinding)
	mux.HandleFunc("POST /api/security/unsuppress", s.handleUnsuppressFinding)
	mux.HandleFunc("POST /api/exclusions", s.handleCreateExclusion)
	mux.HandleFunc("PATCH /api/exclusions/{id}", s.handleUpdateExclusion)
	mux.HandleFunc("DELETE /api/exclusions/{id}", s.handleDeleteExclusion)
	mux.HandleFunc("POST /api/exclusions/{id}/approve", s.handleApproveExclusion)

	// Settings + users + tests + restart (admin).
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handlePutSettings)
	mux.HandleFunc("GET /api/users", s.handleListUsers)
	mux.HandleFunc("POST /api/users", s.handleCreateUser)
	mux.HandleFunc("PUT /api/users/{id}", s.handleUpdateUser)
	mux.HandleFunc("DELETE /api/users/{id}", s.handleDeleteUser)
	mux.HandleFunc("POST /api/users/{id}/two-step/reset", s.handleResetUserTwoStep)
	mux.HandleFunc("POST /api/test/unifi", s.handleTestUniFi)
	mux.HandleFunc("POST /api/test/proxmox", s.handleTestProxmox)
	mux.HandleFunc("POST /api/test/dns", s.handleTestDNS)
	mux.HandleFunc("POST /api/test/snmp", s.handleTestSNMP)
	mux.HandleFunc("POST /api/test/fingerbank", s.handleTestFingerbank)
	mux.HandleFunc("POST /api/test/alert", s.handleTestAlert)
	mux.HandleFunc("POST /api/restart", s.handleRestart)
	mux.HandleFunc("GET /api/audit", s.handleAudit)
	mux.HandleFunc("GET /api/openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /api/tokens", s.handleListTokens)
	mux.HandleFunc("POST /api/tokens", s.handleCreateToken)
	mux.HandleFunc("DELETE /api/tokens/{id}", s.handleDeleteToken)
	mux.HandleFunc("GET /api/backup", s.handleBackup)
	mux.HandleFunc("POST /api/restore", s.handleRestore)
	mux.HandleFunc("GET /api/restore", s.handleRestoreStatus)
	mux.HandleFunc("DELETE /api/restore", s.handleRestoreCancel)

	// Device icons (§M12). Custom icon assets are public like the bundled ones.
	mux.HandleFunc("GET /api/icons", s.handleListIcons)
	mux.HandleFunc("POST /api/icons", s.handleUploadIcon)
	mux.HandleFunc("DELETE /api/icons/{id}", s.handleDeleteIcon)
	mux.HandleFunc("GET /icons/custom/{id}", s.handleCustomIcon)

	// An unknown API path is a JSON 404 like every other API error. Left to
	// the static handler below, it would be a plain-text 404 that also drops
	// the no-store header (http.FileServer clears Cache-Control on errors).
	// Bare /api gets the same answer directly: without its own pattern the
	// mux would redirect it to /api/ first.
	apiNotFound := func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not found")
	}
	mux.HandleFunc("/api", apiNotFound)
	mux.HandleFunc("/api/", apiNotFound)
	mux.Handle("/", s.withPrefsCookie(web.Handler()))

	return securityHeaders(logRequests(s.log, limitBody(sameOrigin(v1Alias(s.authGate(mux))))))
}

// addrInUse is a taken listen address. It unwraps to the system error, so
// errors.Is(err, syscall.EADDRINUSE) holds, without quoting it.
type addrInUse struct {
	addr string
	err  error
}

func (e addrInUse) Error() string {
	return fmt.Sprintf("api: %s is already in use, perhaps by another Tessera; stop it or change api.listen_addr", e.addr)
}
func (e addrInUse) Unwrap() error { return e.err }

// Listen binds the listen address without serving yet. The daemon calls it
// before it starts anything else, so a port that is already taken (another
// Tessera, most often) stops the start with an error instead of leaving a
// process running that collects and probes but cannot be reached.
func (s *Server) Listen() error {
	if s.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", s.http.Addr)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return addrInUse{addr: s.http.Addr, err: err}
		}
		return fmt.Errorf("api: listen %s: %w", s.http.Addr, err)
	}
	s.ln = ln
	return nil
}

// UseListener hands the server a socket already bound to its listen
// address, so the daemon can bind before it changes anything at start.
func (s *Server) UseListener(ln net.Listener) { s.ln = ln }

// ListenAndServe binds, if Listen has not, and serves (HTTP or HTTPS) until
// ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}
	ln := s.ln

	var serve func() error
	scheme := "http"
	if s.tls.Enabled {
		cert, key, terr := s.ensureTLS()
		if terr != nil {
			_ = ln.Close()
			return terr
		}
		scheme = "https"
		serve = func() error { return s.http.ServeTLS(ln, cert, key) }
	} else {
		serve = func() error { return s.http.Serve(ln) }
	}

	errc := make(chan error, 1)
	go func() {
		s.log.Info("api listening", "addr", s.http.Addr, "scheme", scheme)
		if err := serve(); err != nil && err != http.ErrServerClosed {
			errc <- err
		}
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.http.Shutdown(shutCtx)
	case err := <-errc:
		return err
	}
}

// ── helpers ──────────────────────────────────────────────────────────────────

// checkDataDir runs the DataDirCheck, if any, before a write into the data
// directory.
func (s *Server) checkDataDir() error {
	if s.dataDirCheck == nil {
		return nil
	}
	return s.dataDirCheck()
}

// entities is the entity layer as the read API shows it: each host carries
// the exclusion in effect for it, and hidden devices are left out unless the
// request asks for them with include_hidden=true.
func (s *Server) entities(r *http.Request) (entity.Snapshot, error) {
	snap, err := s.store.LoadEntities(r.Context())
	if err != nil {
		return snap, err
	}
	return s.forViewer(r, s.exclusions.View(snap, includeHidden(r))), nil
}

// forViewer strips what a viewer must not learn about hidden devices from a
// snapshot that already has them removed: the marks their exclusions leave on
// other hosts. It changes nothing for an operator or admin.
func (s *Server) forViewer(r *http.Request, snap entity.Snapshot) entity.Snapshot {
	if !canSeeHidden(r) {
		exclusion.RedactForViewer(&snap)
	}
	return snap
}

// entitiesAll is the entity layer with exclusions applied and nothing hidden:
// for a request about one host by id, and for counts that must add up.
func (s *Server) entitiesAll(ctx context.Context) (entity.Snapshot, error) {
	snap, err := s.store.LoadEntities(ctx)
	if err != nil {
		return snap, err
	}
	s.exclusions.Apply(&snap)
	return snap, nil
}

// includeHidden reports whether the request asked for hidden devices and may
// see them. A hidden exclusion is access control for viewers (2.0 B1): only
// an operator or an admin may ask, and a viewer's include_hidden is ignored.
func includeHidden(r *http.Request) bool {
	if !canSeeHidden(r) {
		return false
	}
	switch strings.ToLower(r.URL.Query().Get("include_hidden")) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// canSeeHidden reports whether the caller may learn anything about hidden
// devices: operators and admins may; a viewer is told nothing, not even that
// an address is in use.
func canSeeHidden(r *http.Request) bool {
	p, ok := principalFrom(r.Context())
	return ok && account.CanEdit(p.role)
}

// entitiesFor is the entity layer with exclusions applied, with nothing
// hidden for an operator or admin (counts that must add up, a request about
// one host by id) and with hidden devices removed for a viewer.
func (s *Server) entitiesFor(r *http.Request) (entity.Snapshot, error) {
	snap, err := s.entitiesAll(r.Context())
	if err != nil || canSeeHidden(r) {
		return snap, err
	}
	return s.forViewer(r, s.exclusions.Hide(snap)), nil
}

// hiddenSubjects returns the observation subjects of hidden devices this
// request must not see, or nil when it may see them (include_hidden from an
// operator or admin).
func (s *Server) hiddenSubjects(r *http.Request) (map[string]bool, error) {
	hidden, _, err := s.hiddenSubjectsUpTo(r)
	return hidden, err
}

// hiddenSubjectsUpTo is hiddenSubjects with the id of the newest log row it
// had seen when it started. A read of the log holds itself to that id
// (store.ObservationFilter.UpToID): a row written while the hidden set was
// worked out, such as a hidden device's first row at a new address, would
// otherwise be shown before the set that hides it (2.1.1). The row shows on
// the next read, with the set that has seen it. The id is 0 when nothing is
// hidden from the request.
func (s *Server) hiddenSubjectsUpTo(r *http.Request) (map[string]bool, int64, error) {
	if includeHidden(r) {
		return nil, 0, nil
	}
	// Read first: every row up to it is committed, so the reads below see
	// all of them.
	mark, err := s.store.LastObservationID(r.Context())
	if err != nil {
		return nil, 0, err
	}
	snap, err := s.entitiesAll(r.Context())
	if err != nil {
		return nil, 0, err
	}
	var hidden map[string]bool
	if !canSeeHidden(r) {
		hidden, err = s.viewerHidden(r.Context(), snap)
	} else {
		hidden, err = s.hiddenOf(r.Context(), snap)
	}
	if err != nil {
		return nil, 0, err
	}
	return hidden, mark, nil
}

// hiddenWindow is how far back the log is read for addresses and bindings
// the entity layer does not have yet. The entity layer is rebuilt every 30
// seconds; anything older than this is in it already, so the snapshot covers
// it.
const hiddenWindow = 10 * time.Minute

// ownsAddress reports whether an ip_binding from src means the MAC holds the
// address, not that it answered for it. mDNS is left out: a Bonjour sleep
// proxy answers A records for the hosts it stands in for, so a hidden proxy
// would hide them, and a visible one would be hidden with a hidden host.
// SSDP and NetBIOS bindings are weaker evidence than these and are left out
// too; a new device is seen by ARP or DHCP within seconds anyway.
func ownsAddress(src observation.Source) bool {
	switch src {
	case observation.SourcePassiveARP, observation.SourceActiveARP, observation.SourcePassiveDHCP,
		observation.SourcePassiveDHCP6, observation.SourceDHCPLeases, observation.SourceUniFi,
		observation.SourceProxmox, observation.SourceManual:
		return true
	}
	return false
}

// hiddenOf is exclusion.HiddenSubjects, plus what the log saw lately that the
// entity layer does not have yet: addresses inside a hidden range, the MACs
// recently bound to a hidden address, the MACs of new devices seen with a
// hidden host name, and the addresses recently bound to a hidden MAC. Without them, a new device at a hidden address would reach a
// viewer through the observation log and the events (its MAC and host name)
// until the next reconcile, and so would a hidden MAC's new address.
//
// Only bindings that mean ownership carry hiding across (ownsAddress). From
// an address to its MAC, only an address hidden in its own right counts: a
// hidden IP target or one inside a hidden range. A hidden MAC's last-known
// address is hidden until that device turns up elsewhere, and the visible
// device that takes it over must not be hidden with it. Nor is hiding
// carried from a controller-declared honeypot address to the MAC that
// answers ARP for it: that MAC is the gateway hosting the honeypot, and it
// answers for as long as the honeypot exists. Reconcile's ownership guard
// (currentOwner) skips the same addresses.
func (s *Server) hiddenOf(ctx context.Context, snap entity.Snapshot) (map[string]bool, error) {
	hidden := s.exclusions.HiddenSubjects(snap)
	prefixes := s.exclusions.HiddenPrefixes()
	names := s.exclusions.HiddenNameTargets()
	if len(hidden) == 0 && len(prefixes) == 0 && len(names) == 0 {
		return hidden, nil
	}
	since := time.Now().Add(-hiddenWindow)
	seen, err := s.store.RecentAddresses(ctx, since)
	if err != nil {
		return nil, err
	}
	declared := s.exclusions.ControllerAddresses()
	targets := s.exclusions.HiddenAddressTargets()
	inRange := func(a string) bool {
		if len(prefixes) == 0 {
			return false
		}
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return false
		}
		ip = ip.Unmap().WithZone("")
		for _, p := range prefixes {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	// A device the entity layer does not have yet, seen with a host name a
	// hidden FQDN exclusion names, is hidden by its MAC (2.1.1). Once the
	// entity layer has the device, the exclusion's resolved addresses decide,
	// as they do for every view built from it; a visible device that merely
	// shares the name is not hidden from the log while it stays visible
	// everywhere else.
	// byName holds the MACs hidden only by a name they announced. Anyone
	// can announce a name, so such a MAC does not take an address a
	// visible device holds in the entity layer: a new device calling
	// itself by a hidden name would otherwise hide that device's rows.
	byName := map[string]bool{}
	if len(names) > 0 {
		sightings, err := s.store.RecentMACHostnames(ctx, since)
		if err != nil {
			return nil, err
		}
		var known map[string]bool
		for _, n := range sightings {
			if !names[exclusion.NormalizeName(n.Name)] {
				continue
			}
			if known == nil {
				known = knownMACs(snap)
			}
			if mac := strings.ToLower(n.MAC); !known[mac] {
				hidden[mac], hidden["mac:"+mac] = true, true
				byName[mac] = true
			}
		}
	}
	// First the addresses, and the MACs that own one hidden in its own
	// right; then the addresses a hidden MAC owns, including one found just
	// now, so a new device's other addresses go with it.
	for _, b := range seen {
		ownRight := targets[b.Addr] || inRange(b.Addr)
		if ownRight {
			hidden[b.Addr], hidden["ip:"+b.Addr] = true, true
		}
		if b.MAC != "" && ownRight && ownsAddress(b.Source) && !declared[b.Addr] {
			hidden[b.MAC], hidden["mac:"+b.MAC] = true, true
		}
	}
	var visibleOwned map[string]bool
	if len(byName) > 0 {
		visibleOwned = visibleAddresses(snap, hidden)
	}
	for _, b := range seen {
		if b.MAC != "" && hidden[b.MAC] && ownsAddress(b.Source) && !(byName[b.MAC] && visibleOwned[b.Addr]) {
			hidden[b.Addr], hidden["ip:"+b.Addr] = true, true
		}
	}
	return hidden, nil
}

// visibleAddresses is every address the entity layer gives a device that is
// not hidden (hidden being the subjects hidden so far).
func visibleAddresses(snap entity.Snapshot, hidden map[string]bool) map[string]bool {
	shown := map[int64]bool{}
	for _, h := range snap.Hosts {
		if !(h.Exclusion != nil && h.Exclusion.Reach.Hidden()) && !hidden[h.StableID] {
			shown[h.ID] = true
		}
	}
	out := map[string]bool{}
	for _, a := range snap.Addresses {
		if a.HostID != nil && a.State != entity.StateFree && shown[*a.HostID] {
			out[a.IP] = true
		}
	}
	return out
}

// knownMACs is every MAC the entity layer has a device for: its interfaces
// and the hosts keyed by MAC.
func knownMACs(snap entity.Snapshot) map[string]bool {
	out := make(map[string]bool, len(snap.Interfaces)+len(snap.Hosts))
	for _, i := range snap.Interfaces {
		out[strings.ToLower(i.MAC)] = true
	}
	for _, h := range snap.Hosts {
		if v, ok := strings.CutPrefix(h.StableID, "mac:"); ok {
			out[strings.ToLower(v)] = true
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func contextWithTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}

// appCSP is the global Content-Security-Policy for the UI and API.
//
// The app is entirely first-party and self-contained (one external app.js, no
// inline <script>, no inline event handlers, no eval, no CDN/font origins), so
// scripts lock down to 'self' with NO 'unsafe-inline' or 'unsafe-eval' — the
// strong form that actually stops injected script from running.
//
// style-src needs 'unsafe-inline' because the UI sets ~30 inline style=
// attributes from JS (icon masks, chart geometry, show/hide). Inline CSS is a
// far weaker vector than script, and removing it would mean rewriting the render
// layer for little gain.
//
// Handlers may override this with something stricter — the custom-icon route
// sets its own sandbox CSP for operator-uploaded SVGs, and since it Sets the
// header after this middleware, the stricter policy wins.
const appCSP = "default-src 'none'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self'; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"form-action 'self'; " +
	"base-uri 'none'; " +
	"frame-ancestors 'none'; " +
	"object-src 'none'"

// securityHeaders applies the global CSP plus the standard hardening headers to
// every response. Deliberately no HSTS: Tessera commonly runs plain HTTP on a
// LAN, and pinning HTTPS there would lock operators out.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", appCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY") // legacy backstop for frame-ancestors
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// v1Alias serves the stable /api/v1/* surface by rewriting to the same /api/*
// handlers — one contract, one implementation, guaranteed parity. New consumers
// (dashboards, sync jobs, scripts) pin /api/v1 for a stable path; the bare
// /api/* stays as a convenience alias that tracks latest. Rewriting happens
// before authGate, so auth applies to the resolved path unchanged.
func v1Alias(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/api/" + strings.TrimPrefix(r.URL.Path, "/api/v1/")
			// Keep an escaped path in step, or an escaped slash inside one
			// segment (a CIDR in /subnet/{cidr}/map) would split it in two.
			if r.URL.RawPath != "" {
				r2.URL.RawPath = "/api/" + strings.TrimPrefix(r.URL.RawPath, "/api/v1/")
			}
			next.ServeHTTP(w, r2)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func logRequests(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		log.Debug("api request", "method", r.Method, "path", r.URL.Path)
	})
}

// dbPath is the database file the backup, restore and size code works on:
// the file a plain path or a file: URI names, without its query, or "" for
// an in-memory database, which has no file to back up or restore into
// (those report themselves unavailable). The DSN itself is never kept: its
// query could carry something private, and Settings shows this value.
func dbPath(dsn string) string {
	if path, ok := sqlite.DatabaseFile(dsn); ok {
		return path
	}
	return ""
}

// databaseLabel is what Settings > About shows for the database: its file,
// "in memory", or "" when the server was given no DSN.
func (s *Server) databaseLabel() string {
	if s.dsn == "" && s.dbInMemory {
		return "in memory"
	}
	return s.dsn
}
