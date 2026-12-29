// Package app wires Tessera's pieces together and runs the daemon lifecycle:
// open storage, migrate, start the enabled collectors, and run the reconcile
// loop until the context is canceled, then shut down cleanly.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/alert"
	"github.com/breed007/Tessera/internal/api"
	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/collector/active"
	"github.com/breed007/Tessera/internal/collector/dhcp"
	"github.com/breed007/Tessera/internal/collector/dns"
	"github.com/breed007/Tessera/internal/collector/fingerbank"
	"github.com/breed007/Tessera/internal/collector/passive"
	"github.com/breed007/Tessera/internal/collector/proxmox"
	"github.com/breed007/Tessera/internal/collector/unifi"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/coverage"
	"github.com/breed007/Tessera/internal/decoy"
	"github.com/breed007/Tessera/internal/devicelist"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/health"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/release"
	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// Version (marketing) and Build (YYYY.MM.DD.HH.mm stamp) are set by main from its
// ldflag-injected values, then surfaced to the UI footer via the API. They
// are for display only; release.Version gates database compatibility.
var (
	Version = release.Version
	Build   = "dev"
)

// App holds the wired-up daemon.
type App struct {
	cfg        config.Config // effective config (file + DB settings overlay)
	log        *slog.Logger
	store      store.Store
	recon      *reconcile.Reconciler
	collectors []collector.Collector
	api        *api.Server
	obsBuf     *observation.BufferedAppender // backpressure-tolerant collector write path
	restart    func()                        // triggers a graceful restart (set by main)
	rescanMu   sync.Mutex                    // serializes on-demand (UI) rescans
	alerts     *alert.Engine                 // dispatches notifications on reconcile deltas
	exclusions *exclusion.Registry           // shared by the prober, rescans, alerts and the API
	probeGate  <-chan struct{}               // closed after the controller's first honeypot sync; nil without a controller
	deviceList *devicelist.Source            // the opted-in UniFi device list download; nil when off
	held       *claim                        // data directory lock (and the socket until the API takes it)
	scratch    *scratchDir                   // an in-memory instance's private directory, removed by Close; nil otherwise
	closeOnce  sync.Once                     // Close runs once (a restart in place closes early)
	decoys     decoy.Store                   // where the decoy heuristic writes its suggestions
	started    time.Time                     // when New ran; bounds the wait for the first honeypot sync
	health     *health.Tracker               // collector collapse warning (2.0 E6)
	skipped    []string                      // configured subnets the sweep skips, with why
	heldAvail  map[string]bool               // hosts whose offline row is held back; touched only by the reconcile loop
}

// New builds the App: opens the store, applies DB settings over the file config,
// bootstraps the admin user, and constructs the enabled collectors from the
// EFFECTIVE config. The caller owns the lifecycle via Run/Close.
//
// New takes the data directory lock, as NewDaemon does, but binds no port.
// The lock is what makes creating secret.key safe. `tessera run` and
// `tessera demo` start with NewDaemon.
func New(ctx context.Context, fileCfg config.Config, log *slog.Logger) (*App, error) {
	lock, err := lockStore(fileCfg)
	if err != nil {
		return nil, err
	}
	held := &claim{lock: lock}
	a, err := newApp(ctx, fileCfg, log, held)
	if err != nil {
		held.release()
		return nil, err
	}
	return a, nil
}

// NewDaemon is New for `tessera run`. It first locks the data directory and
// binds the listen port, so a second instance, or one whose port is taken,
// fails with ErrInUse and leaves the staged restore, the schema and the
// setup token as it found them.
func NewDaemon(ctx context.Context, fileCfg config.Config, log *slog.Logger) (*App, error) {
	held, err := claimStart(fileCfg)
	if err != nil {
		return nil, err
	}
	a, err := newApp(ctx, fileCfg, log, held)
	if err != nil {
		held.release()
		return nil, err
	}
	return a, nil
}

func newApp(ctx context.Context, fileCfg config.Config, log *slog.Logger, held *claim) (*App, error) {
	fileCfg.API.TLSCertFile = strings.TrimSpace(fileCfg.API.TLSCertFile)
	fileCfg.API.TLSKeyFile = strings.TrimSpace(fileCfg.API.TLSKeyFile)
	// Not a config refusal: a missing, unreadable or mismatched file may be
	// a mount not ready yet or a renewal in progress, so it exits 1 and the
	// service manager tries again.
	if err := checkTLSFiles(fileCfg.API, log); err != nil {
		return nil, err
	}
	// A staged restore (uploaded via the UI) is swapped in before the DB opens.
	var restored *restorestatus.Status
	if fileCfg.Storage.Driver == "sqlite" {
		var err error
		if restored, err = prepareDatabase(fileCfg.Storage.DSN, log); err != nil {
			return nil, err
		}
		if r := applyPendingRestore(fileCfg.Storage.DSN, log); r != nil {
			restored = r
		}
	}
	var plan *upgradePlan
	if fileCfg.Storage.Driver == "sqlite" {
		var err error
		if plan, err = checkUpgrade(ctx, fileCfg.Storage.DSN, log); err != nil {
			return nil, err
		}
	}
	st, err := openStore(fileCfg)
	if err != nil {
		return nil, storeFailed("open", fileCfg.Storage.DSN, err)
	}
	if plan != nil && plan.pending {
		if _, _, err := preUpgradeBackup(ctx, st, plan, log); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		recordRetry(plan, log)
		return nil, storeFailed("migrate", fileCfg.Storage.DSN, err)
	}
	clearRetry(plan)
	logOrphanRepair(log, st.OrphanRepair())
	log.Info("storage ready", "driver", fileCfg.Storage.Driver, "database", logDatabase(fileCfg.Storage.DSN))

	// The data directory holds the secret key, the setup token, the
	// self-signed certificate, custom icons and the device list. An
	// in-memory database has none: its instance gets a private directory of
	// its own that Close removes, so nothing it writes outlives it or lands
	// in the directory it was started in.
	dataDir, onDisk := dataDirOf(fileCfg.Storage.DSN)
	var scratch *scratchDir
	var dirCheck func() error // run before each write into the directory; nil when it is the data directory
	if !onDisk {
		if scratch, err = newScratchDir(); err != nil {
			_ = st.Close()
			return nil, err
		}
		dataDir, dirCheck = scratch.path, scratch.check
		log.Info("in-memory database: this run's files are kept in a private directory removed at shutdown", "dir", scratch.path)
	}
	built := false
	defer func() {
		if !built && scratch != nil {
			_ = scratch.remove()
		}
	}()

	// Secrets cipher: use the env key, or load/create a persisted one (§M11).
	// An in-memory instance generates one for this run and never writes it:
	// the secrets it encrypts vanish with the database at exit.
	masterKey := fileCfg.Secrets.SecretKey
	if masterKey == "" {
		if !onDisk {
			masterKey = secret.GenerateKey()
		} else if masterKey, err = loadOrCreateMasterKey(ctx, dataDir, held.lockFile()); err != nil {
			_ = st.Close()
			return nil, err
		}
	} else if onDisk && held.lockFile() != nil {
		// loadOrCreateMasterKey clears these on the other path. They are only
		// ever a crashed start's temporary copies, never a key in use, so
		// they go whichever key this start uses.
		removeKeyLeftovers(dataDir)
	}
	cipher, err := secret.New(masterKey)
	if err != nil {
		_ = st.Close()
		return nil, Refused(fmt.Errorf("app: secret key: %w", err))
	}
	settingsSvc := settings.New(st, cipher)
	cfg, err := settingsSvc.Effective(ctx, fileCfg)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("app: load settings: %w", err)
	}

	// Bootstrap the first admin account from the file/env credentials.
	accounts := account.NewManager(st)
	accounts.SetCipher(cipher)
	accounts.SetHostLabel(hostLabel())
	if err := accounts.EnsureBootstrapAdmin(ctx, cfg.API.AuthUser, cfg.Secrets.APIPasswordHash); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("app: bootstrap admin: %w", err)
	}
	if n := accounts.UnreadableTwoStep(ctx); n > 0 {
		log.Warn("two-step sign-in: authenticator keys cannot be read with this secret.key (restored from another server?); those accounts must use a recovery code and set up their app again, or an administrator resets them",
			"accounts", n)
	}
	nUsers, _ := st.CountUsers(ctx)
	authConfigured := cfg.Secrets.APIToken != "" || nUsers > 0

	// First-run mode: no accounts yet → serve the token-gated setup wizard. The
	// token requires host access, so a LAN bind is safe even while unconfigured.
	firstRun := !authConfigured && !cfg.API.AllowInsecure
	var setupToken, setupTokenFile string
	if firstRun {
		if cfg.API.RequireSetupToken {
			// Hardened: completing setup needs a one-time token (host access).
			if setupToken, setupTokenFile, err = newSetupToken(dataDir, dirCheck); err != nil {
				_ = st.Close()
				return nil, err
			}
			log.Warn("FIRST-RUN SETUP — browse to the UI and enter the setup token",
				"token", setupToken, "token_file", setupTokenFile)
		} else {
			// Open first-run (default): first person to reach the UI is the admin.
			log.Warn("FIRST-RUN SETUP — browse to the UI to create your admin account", "addr", cfg.API.ListenAddr)
		}
	}

	// Exclusions load before any collector exists, so the first sweep already
	// honors them. A failure here is fatal: starting the prober without its
	// exclusions could probe the very address an operator excluded.
	excl := exclusion.New(st, log)
	if err := excl.Load(ctx); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("app: load exclusions: %w", err)
	}

	collectors, gate, err := buildCollectors(cfg, st, excl, accounts, log)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	deviceList := deviceListSource(cfg, dataDir, dirCheck, log)

	// Collector health (2.0 E6). The stored samples load before any
	// collector runs, so a collapse or an outage in progress survives a
	// restart. A load failure starts the history over rather than the daemon
	// failing.
	tracker := health.New(st, health.Params{
		Fraction:   cfg.Health.CollapseFraction,
		Window:     cfg.Health.CollapseWindow,
		MinCycles:  cfg.Health.CollapseMinCycles,
		StaleAfter: cfg.Reconcile.StaleAfter,
	}, log)
	if err := tracker.Load(ctx); err != nil {
		log.Warn("collector health: history not loaded; learning again", "err", err)
	}
	tracker.SetEventLog(st.AppendEvents)
	for _, c := range collectors {
		if r, ok := c.(collector.CycleReporter); ok {
			r.SetCycleObserver(tracker.Observe)
			tracker.Watch(c.Name())
		}
	}
	var skipped []string
	if cfg.ActiveProbe.Enabled {
		_, skipped, _ = active.EnumerateTargets(cfg.ActiveProbe.Subnets)
	}

	a := &App{
		cfg:        cfg,
		log:        log,
		store:      st,
		collectors: collectors,
		obsBuf:     observation.NewBufferedAppender(st, 8192, log),
		recon: reconcile.New(st, log, reconcile.Params{
			StaleAfter:         cfg.Reconcile.StaleAfter,
			FreeAfter:          cfg.Reconcile.FreeAfter,
			ConfidenceHalfLife: cfg.Reconcile.ConfidenceHalfLife,
		}),
		exclusions: excl,
		deviceList: deviceList,
		probeGate:  gate,
		started:    time.Now(),
		decoys:     st,
		health:     tracker,
		skipped:    skipped,
		alerts: alert.New(excludingStore{Store: st, excl: excl}, alert.Config{
			Enabled: cfg.Alerts.Enabled, Kind: cfg.Alerts.Kind, URL: cfg.Secrets.AlertWebhookURL,
			NewDevice: cfg.Alerts.NewDevice, Offline: cfg.Alerts.Offline, Online: cfg.Alerts.Online,
			IPChanged: cfg.Alerts.IPChanged, Conflict: cfg.Alerts.Conflict, RiskyService: cfg.Alerts.RiskyService,
		}, log),
	}

	if cfg.API.Enabled {
		// Bind is permitted when auth is configured OR we're in token-gated
		// first-run OR auth is explicitly disabled (§M8/§M11). As called here
		// it cannot refuse: firstRun is !authConfigured && !AllowInsecure, so
		// one of the three always holds. A first run on the LAN is allowed by
		// design, for the setup-token flow. The check stays as a guard should
		// firstRun's definition change.
		if err := api.CheckBindSecurity(cfg.API.ListenAddr, authConfigured || firstRun, cfg.API.AllowInsecure); err != nil {
			_ = st.Close()
			return nil, Refused(err)
		}
		a.api = api.New(api.Options{
			ListenAddr:      cfg.API.ListenAddr,
			Token:           cfg.Secrets.APIToken,
			TLS:             api.TLSOptions{Enabled: cfg.API.TLS, CertFile: cfg.API.TLSCertFile, KeyFile: cfg.API.TLSKeyFile},
			DataDir:         dataDir,
			DataDirCheck:    dirCheck,
			DSN:             cfg.Storage.DSN,
			AllowInsecure:   cfg.API.AllowInsecure,
			FirstRun:        firstRun,
			SetupToken:      setupToken,
			SetupTokenFile:  setupTokenFile,
			Accounts:        accounts,
			Settings:        settingsSvc,
			EffectiveConfig: cfg,
			BaseConfig:      &fileCfg,
			Store:           st,
			Exclusions:      excl,
			Reconcile:       func(ctx context.Context) error { _, e := a.recon.Rebuild(ctx); return e },
			Rescan:          a.Rescan,
			ProbeReady:      a.probeReady,
			Statuses:        a.Statuses,
			Coverage:        a.Coverage,
			Dropped:         func() int64 { return a.obsBuf.Dropped() },
			Version:         Version,
			Build:           Build,
			OnRestart:       a.requestRestart,
			RestoreOutcome:  restored,
			Log:             log,
		})
		if ln := held.takeListener(cfg.API.ListenAddr); ln != nil { // nil-safe
			a.api.UseListener(ln)
		}
	}
	a.held = held
	a.scratch = scratch

	a.alerts.SetAbsenceHold(a.holdAbsence)
	a.alerts.SetCatchUp(a.health.Params().Window)

	built = true
	return a, nil
}

// holdAbsence reports whether a host that has gone offline should not be
// reported as offline, because every collector that saw it is in collapse.
func (a *App) holdAbsence(ctx context.Context, snap entity.Snapshot, h entity.Host) bool {
	return a.health.Holds(ctx, a.store.CollectorsForSubjects, snap, h)
}

// Coverage assembles GET /api/v1/coverage (2.0 E6).
func (a *App) Coverage(ctx context.Context) (coverage.Report, error) {
	firings, err := a.store.ListCoverage(ctx)
	if err != nil {
		return coverage.Report{}, err
	}
	excl, err := a.store.ListExclusions(ctx)
	if err != nil {
		return coverage.Report{}, err
	}
	v := coverage.Visibility{
		Unprivileged:  coverage.Unprivileged(),
		CaptureBuilt:  passive.CaptureBuilt,
		SensorEnabled: a.cfg.Sensor.Enabled && len(a.cfg.Sensor.Sources) > 0,
		ProberEnabled: a.cfg.ActiveProbe.Enabled,
		ICMPMode:      active.ICMPOff,
		Skipped:       a.skipped,
		Statuses:      a.Statuses(),
		Exclusions:    excl,
	}
	for _, c := range a.collectors {
		v.Running = append(v.Running, c.Name())
		switch c := c.(type) {
		case *passive.Sensor:
			v.SensorTried, v.SensorOpen = c.Capturing()
		case *active.Prober:
			v.ICMPMode = c.ICMP()
		}
	}
	return coverage.Build(time.Now(), firings, a.health.States(), v), nil
}

// SetRestart provides the callback that triggers a graceful restart (main wires
// it to the run-context cancel; the process then exits and systemd restarts it).
func (a *App) SetRestart(fn func()) { a.restart = fn }

func (a *App) requestRestart() {
	a.log.Info("restart requested (applying settings)")
	if a.restart != nil {
		a.restart()
	}
}

// buildCollectors constructs the enabled collectors. Secrets come from
// cfg.Secrets (env-sourced); they are passed to the collector and never logged.
//
// deviceListSource is the UniFi device list download when the operator has
// opted in and a controller is configured, else nil. With the option off,
// any copy an earlier run downloaded is removed: off means none of
// Ubiquiti's data on this machine.
func deviceListSource(cfg config.Config, dataDir string, dirCheck func() error, log *slog.Logger) *devicelist.Source {
	if !cfg.UniFi.DeviceList {
		if dirCheck != nil {
			devicelist.Use(nil) // a new private directory holds no copy to remove
			return nil
		}
		if err := devicelist.Disable(dataDir); err != nil {
			log.Warn("unifi device list: could not remove the downloaded copy", "err", err)
		}
		return nil
	}
	if !cfg.UniFi.Enabled {
		return nil
	}
	src := devicelist.NewSource(dataDir, log)
	src.Check = dirCheck
	return src
}

// The returned gate is the UniFi poller's first honeypot sync, nil when no
// controller is configured. The prober's first sweep and every rescan wait on
// it, bounded, so a controller-declared honeypot is excluded before Tessera
// sends anything (2.0 E3).
func buildCollectors(cfg config.Config, st store.Store, excl *exclusion.Registry, audit auditor, log *slog.Logger) ([]collector.Collector, <-chan struct{}, error) {
	var cs []collector.Collector
	var gate <-chan struct{}
	disc := cfg.Discovery.Resolve()

	// The controller poller is built first so the prober can wait on it.
	var unifiPoller *unifi.Poller
	if cfg.UniFi.Enabled {
		p, err := unifi.NewPoller(unifi.Config{
			BaseURL:    cfg.UniFi.BaseURL,
			PathPrefix: cfg.UniFi.PathPrefix,
			Site:       cfg.UniFi.Site,
			VerifyTLS:  cfg.UniFi.VerifyTLS,
			Auth: unifi.Auth{
				Username: cfg.Secrets.UniFiUsername,
				Password: cfg.Secrets.UniFiPassword,
				APIKey:   cfg.Secrets.UniFiAPIKey,
			},
		}, cfg.UniFi.PollInterval, log)
		if err != nil {
			return nil, nil, fmt.Errorf("app: build unifi poller: %w", err)
		}
		p.SetHoneypotSync(honeypotSync{excl: excl, st: controllerStore{ExclusionStore: st, auditor: audit}})
		// The settings table keeps when the honeypot list became unreadable,
		// so a restart does not move it.
		if ws, ok := st.(collector.WarningStore); ok {
			p.PersistWarnings(ws)
		}
		unifiPoller = p
		gate = p.FirstPoll()
	}

	if cfg.Sensor.Enabled && len(cfg.Sensor.Sources) > 0 {
		sources := make([]passive.CaptureConfig, 0, len(cfg.Sensor.Sources))
		for _, src := range cfg.Sensor.Sources {
			sources = append(sources, passive.CaptureConfig{
				Kind:        src.Kind,
				NIC:         src.NIC,
				BPF:         src.BPF,
				SnapLen:     65535,
				Promiscuous: true,
			})
		}
		dedupe := time.Duration(cfg.Sensor.DedupeWindowMS) * time.Millisecond
		protocols := passive.Protocols{
			ARP: disc.PassiveARP, DHCP: disc.PassiveDHCP, MDNS: disc.PassiveMDNS,
			SSDP: disc.PassiveSSDP, NetBIOS: disc.PassiveNetBIOS,
		}
		s := passive.NewSensor(sources, dedupe, protocols, log)
		cs = append(cs, s)
		log.Info("collector enabled", "name", s.Name(), "sources", len(sources))
	}

	if cfg.ActiveProbe.Enabled {
		// config validation already guarantees subnets are explicit (§4.2).
		pc := activeProbeConfig(cfg)
		pc.Guard = excl
		pc.StartGate = gate
		p := active.NewProber(pc, log)
		cs = append(cs, p)
		log.Info("collector enabled", "name", p.Name(),
			"subnets", len(cfg.ActiveProbe.Subnets), "cycle", cfg.ActiveProbe.Rate.CycleInterval)
	}

	if unifiPoller != nil {
		cs = append(cs, unifiPoller)
		log.Info("collector enabled", "name", unifiPoller.Name(), "poll_interval", cfg.UniFi.PollInterval)
	}

	if cfg.DHCP.Enabled && len(cfg.DHCP.LeaseFiles) > 0 {
		d := dhcp.New(dhcp.Config{Files: cfg.DHCP.LeaseFiles, Interval: cfg.DHCP.Interval})
		cs = append(cs, d)
		log.Info("collector enabled", "name", d.Name(), "lease_files", len(cfg.DHCP.LeaseFiles))
	}

	if cfg.DNS.Enabled && (len(cfg.DNS.HostsFiles) > 0 || cfg.DNS.ServerURL != "") {
		d := dns.New(dns.Config{
			HostsFiles: cfg.DNS.HostsFiles,
			ServerType: cfg.DNS.ServerType, ServerURL: cfg.DNS.ServerURL,
			ServerUser: cfg.DNS.ServerUser, ServerToken: cfg.Secrets.DNSServerToken, Interval: cfg.DNS.Interval,
		})
		cs = append(cs, d)
		log.Info("collector enabled", "name", d.Name(), "hosts_files", len(cfg.DNS.HostsFiles), "server", cfg.DNS.ServerType)
	}

	if cfg.Proxmox.Enabled {
		for i, inst := range cfg.Proxmox.Instances {
			if inst.BaseURL == "" || i >= config.MaxProxmoxInstances {
				continue
			}
			auth := proxmox.Auth{}
			if inst.AuthMode == "password" {
				auth.Username, auth.Password = inst.Username, cfg.Secrets.ProxmoxPasswords[i]
			} else {
				auth.Token = cfg.Secrets.ProxmoxTokens[i]
			}
			// Health name is index-based so it's ALWAYS unique — user labels can
			// collide (two "prod" instances) and must not merge two pollers into
			// one status badge. The label is display-only (shown in the UI header).
			name := "proxmox"
			if i > 0 {
				name = fmt.Sprintf("proxmox:%d", i+1)
			}
			px := proxmox.NewPoller(name, proxmox.Config{
				BaseURL: inst.BaseURL, VerifyTLS: inst.VerifyTLS, Auth: auth,
			}, cfg.Proxmox.PollInterval, log)
			cs = append(cs, px)
			log.Info("collector enabled", "name", px.Name(), "label", inst.Name, "base_url", inst.BaseURL, "auth", inst.AuthMode)
		}
	}

	// Fingerbank is privacy-relevant and OFF by default (§7): only built when
	// explicitly enabled with a non-off mode.
	if cfg.Fingerbank.Enabled && cfg.Fingerbank.Mode != "off" && cfg.Fingerbank.Mode != "" {
		enricher, err := buildEnricher(cfg)
		if err != nil {
			return nil, nil, err
		}
		fb := fingerbank.NewCollector(enricher, st, time.Minute, log)
		cs = append(cs, fb)
		log.Info("collector enabled", "name", fb.Name(), "mode", cfg.Fingerbank.Mode)
	}

	return cs, gate, nil
}

// activeProbeConfig builds the active prober's Config from the effective config.
// Shared by the scheduled collector and the on-demand Rescan path; the Discovery
// toggles are authoritative for which techniques run (.WithTechniques).
func activeProbeConfig(cfg config.Config) active.Config {
	disc := cfg.Discovery.Resolve()
	// SNMP communities: the visible, editable list plus the legacy single community
	// (env TESSERA_SNMP_COMMUNITY / older DB secret), de-duplicated, so existing
	// installs keep working while operators manage multiple visibly.
	communities := append([]string(nil), cfg.ActiveProbe.SNMPCommunities...)
	if c := cfg.Secrets.SNMPCommunity; c != "" {
		dup := false
		for _, e := range communities {
			if e == c {
				dup = true
				break
			}
		}
		if !dup {
			communities = append(communities, c)
		}
	}
	return active.Config{
		Subnets:         cfg.ActiveProbe.Subnets,
		TCPPorts:        cfg.ActiveProbe.TCPPorts,
		UDPPorts:        cfg.ActiveProbe.UDPPorts,
		ICMP:            disc.ActiveICMP,
		TCP:             disc.ActiveTCP,
		UDP:             disc.ActiveUDP,
		Banners:         disc.ActiveBanners,
		ReverseDNS:      disc.ActiveReverseDNS,
		ARPTable:        disc.ActiveARPTable,
		SNMP:            disc.ActiveSNMP,
		MDNS:            disc.ActiveMDNS,
		Media:           disc.ActiveMedia,
		NTLM:            disc.ActiveNTLM,
		Proxmox:         disc.ActiveProxmox,
		ESPHome:         disc.ActiveESPHome,
		Identity:        disc.ActiveIdentity,
		TCPBehavioral:   disc.TCPBehavioral,
		ThoroughWake:    disc.ThoroughWake,
		SNMPCommunities: communities,
		MaxProbesPerSec: cfg.ActiveProbe.Rate.MaxProbesPerSec,
		CycleInterval:   cfg.ActiveProbe.Rate.CycleInterval,
		Interface:       cfg.ActiveProbe.Interface,
	}.WithTechniques()
}

// Statuses returns the connection health of every collector that reports it
// (UniFi, Fingerbank) — surfaced in the Settings UI.
func (a *App) Statuses() []collector.Status {
	var out []collector.Status
	for _, c := range a.collectors {
		if r, ok := c.(collector.Reporter); ok {
			out = append(out, r.Status())
		}
	}
	return out
}

// Rescan probes the given addresses once on demand (the UI "Rescan" action) and
// rebuilds the entity layer so the result is immediately visible. It uses a
// one-shot prober built from the effective config, so it works even when the
// scheduled active sweep is disabled. Serialized: concurrent rescans queue
// rather than multiplying the probe rate.
func (a *App) Rescan(ctx context.Context, targets []netip.Addr) error {
	a.rescanMu.Lock()
	defer a.rescanMu.Unlock()

	if err := a.waitProbeGate(ctx); err != nil {
		return err
	}
	pc := activeProbeConfig(a.cfg)
	pc.Guard = a.exclusions // the rescan ignores scope, never exclusions
	p := active.NewProber(pc, a.log)
	sink := observation.NewSink("active", a.obsBuf)
	p.ProbeOnce(ctx, targets, sink)
	_, err := a.recon.Rebuild(ctx)
	return err
}

// excludingStore is the store as the alert engine sees it: every host read
// carries its exclusion, so a no-alert or hidden device never alerts.
type excludingStore struct {
	*sqlite.Store
	excl *exclusion.Registry
}

func (s excludingStore) LoadEntities(ctx context.Context) (entity.Snapshot, error) {
	snap, err := s.Store.LoadEntities(ctx)
	if err != nil {
		return snap, err
	}
	s.excl.Apply(&snap)
	return snap, nil
}

// buildEnricher constructs the Fingerbank enricher for the configured mode. The
// API key (api mode) comes from the environment and is never logged.
func buildEnricher(cfg config.Config) (fingerbank.Enricher, error) {
	switch cfg.Fingerbank.Mode {
	case "api":
		return fingerbank.NewAPI(fingerbank.APIConfig{
			Key:        cfg.Secrets.FingerbankKey,
			MaxPerHour: cfg.Fingerbank.Rate.MaxPerHour,
			Burst:      cfg.Fingerbank.Rate.Burst,
			CacheTTL:   cfg.Fingerbank.CacheTTL,
		})
	case "local_db":
		return fingerbank.NewLocalDB(cfg.Fingerbank.DBPath)
	default:
		return fingerbank.NewOff(), nil
	}
}

// openStore builds the configured storage driver behind the store.Store seam.
// openStore returns the concrete *sqlite.Store, which satisfies store.Store plus
// the account.Store and settings.Store capability interfaces used by §M10.
// applyPendingRestore swaps in a database staged by the restore endpoint
// (<dsn>.restore) before the store opens. The staged file must already be a
// migrated Tessera database AND accept this build's migrations; anything else is
// discarded, so a bad upload can never replace a working database. The replaced
// DB is kept as <dsn>.prev for one generation, and is put back if the swap fails.
//
// It returns the outcome of this attempt, or nil when nothing was staged.
// The outcome is also saved beside the database for later starts; when that
// fails (a full disk often means it does), Unsaved says so and the API shows
// this copy until the next start.
func applyPendingRestore(dsn string, log *slog.Logger) *restorestatus.Status {
	// The swap works on files, so neither the query a DSN may carry nor
	// the file: of a URI is part of any name here (the restore endpoint
	// stages under the same path). An in-memory database has nothing staged.
	path, ok := sqlite.DatabaseFile(dsn)
	if !ok {
		return nil
	}
	dsn = path
	restore := dsn + ".restore"
	fi, err := os.Stat(restore)
	if err != nil {
		return nil // nothing staged
	}
	need := restorestatus.NeedFor(fi.Size())
	discard := func() {
		_ = os.Remove(restore)
		for _, sfx := range walSidecars {
			_ = os.Remove(restore + sfx)
		}
	}
	attempts := 1
	if prev, ok := restorestatus.Read(dsn); ok && prev.Outcome == restorestatus.WillRetry {
		attempts = prev.Attempts + 1
	}
	record := func(st restorestatus.Status) *restorestatus.Status {
		if err := restorestatus.Write(dsn, st); err != nil {
			st.Unsaved = true
			log.Warn("restore: could not save the outcome; Settings shows it until the next start", "err", err)
		}
		return &st
	}
	// fail records why the restore was not applied. Whatever happens, the
	// live database is left as it was and the start goes on with it: a
	// restore never keeps Tessera down. A cause that can clear up keeps the
	// staged file for the next start; one in the file itself deletes it.
	fail := func(what string, err error) *restorestatus.Status {
		c := restorestatus.ClassifyAt(err, filepath.Dir(dsn), need)
		st := restorestatus.Status{
			At: time.Now().UTC(), Reason: c.Reason, Message: c.Message, Next: c.Next,
			Detail: err.Error(), Attempts: attempts,
		}
		if c.Permanent {
			discard()
			st.Outcome = restorestatus.Rejected
			log.Error("restore rejected; the staged file was deleted and the live database is untouched",
				"step", what, "reason", c.Reason, "err", err)
		} else {
			st.Outcome = restorestatus.WillRetry
			log.Error("restore not applied; the staged file is kept and tried again at the next start, and the live database is untouched",
				"step", what, "reason", c.Reason, "attempt", attempts, "err", err)
		}
		return record(st)
	}

	repaired, err := checkStaged(restore, log)
	if err != nil {
		return fail("check", err)
	}
	// Validation opened the staged file in WAL mode and closed it cleanly,
	// which checkpoints it; any leftover sidecars are empty. None may stay:
	// the swap renames only the file.
	if err := removeSidecars(restore); err != nil {
		return fail("clear the staged file's sidecars", err)
	}

	// Swap: set the live DB aside as .prev, then move the staged file into
	// place. SQLite finds a write-ahead log by name, so a -wal left at the
	// live name would be replayed onto the restored file: the live file's
	// sidecars go with it, and the staged file goes into place only once
	// none is left. A journal written before each step lets the next start
	// finish or undo a swap a crash interrupted (recoverSwap).
	prev := dsn + ".prev"
	live := exists(dsn)
	if live {
		// The previous generation goes only now, with a live database here.
		if err := removeFiles(prev); err != nil {
			return fail("clear the previous copy", err)
		}
	} else {
		if exists(prev) {
			// checkLiveDatabase refuses this before we get here.
			return fail("set the live database aside", fmt.Errorf("%w (%s) but %s exists", errNoLiveDatabase, dsn, prev))
		}
		// Sidecars with no database file belong to nothing; keep them aside.
		if err := moveStraySidecars(dsn, log); err != nil {
			return fail("clear a stale write-ahead log", err)
		}
	}
	j := swapJournal{Phase: phaseAside, At: time.Now().UTC(), Live: live, Attempts: attempts, Repaired: repaired}
	if err := writeJournal(dsn, j); err != nil {
		return fail("record the swap", err)
	}
	if crashAt("aside") {
		return nil
	}
	// undo puts the live set back after a step failed (a crash is undone
	// by recoverSwap at the next start instead).
	undo := func(what string, err error) *restorestatus.Status {
		if live {
			if rerr := rollBack(dsn, log); rerr != nil {
				log.Error("restore: could not put the live database back; the next start tries again", "err", rerr)
				return fail(what, err)
			}
		}
		if cerr := clearJournal(dsn); cerr != nil {
			log.Warn("restore: could not clear the swap journal", "err", cerr)
		}
		return fail(what, err)
	}
	if live {
		if err := renameSynced(dsn, prev); err != nil {
			return undo("set the live database aside", err)
		}
		if crashAt("live-moved") {
			return nil
		}
		for _, sfx := range walSidecars {
			if !exists(dsn + sfx) {
				continue
			}
			if err := renameSynced(dsn+sfx, prev+sfx); err != nil {
				return undo("set the live database's "+sfx+" aside", err)
			}
			if crashAt("moved" + sfx) {
				return nil
			}
		}
	}
	j.Phase = phasePlace
	if err := writeJournal(dsn, j); err != nil {
		return undo("record the swap", err)
	}
	if crashAt("place") {
		return nil
	}
	for _, sfx := range walSidecars {
		if exists(dsn + sfx) {
			return undo("swap the database into place", fmt.Errorf("%s is still there after the live database was set aside", dsn+sfx))
		}
	}
	if err := renameSynced(restore, dsn); err != nil {
		return undo("swap the database into place", err)
	}
	if crashAt("placed") {
		return nil
	}
	j.Phase = phaseDone
	if err := writeJournal(dsn, j); err != nil {
		// The swap is complete; only the record of it is missing.
		log.Warn("restore: could not record the completed swap", "err", err)
	}
	if crashAt("done") {
		return nil
	}
	log.Warn("database restored from staged backup", "dsn", dsn, "previous", prev)
	st, err := finishSwap(dsn, j, log)
	if err != nil {
		log.Warn("restore: could not clear the swap journal; the next start clears it", "err", err)
	}
	return st
}

// prepareDatabase runs before the database at dsn is opened: it finishes
// or undoes a restore swap a crash interrupted, and refuses to go on when
// opening would create an empty database in place of data kept in .prev.
// It returns the outcome of a swap it completed, or nil.
func prepareDatabase(dsn string, log *slog.Logger) (*restorestatus.Status, error) {
	path, ok := sqlite.DatabaseFile(dsn)
	if !ok {
		return nil, nil
	}
	st, err := recoverSwap(path, log)
	if err != nil {
		// Not a refusal: a full or read-only disk can stop the rollback,
		// and the next start tries again. Nothing is opened meanwhile.
		return nil, fmt.Errorf("app: finish an interrupted restore: %w", err)
	}
	if err := checkLiveDatabase(path); err != nil {
		return nil, err
	}
	return st, nil
}

// walSidecars are the files SQLite keeps beside a database in WAL mode.
var walSidecars = []string{"-wal", "-shm"}

// removeSidecars deletes path's -wal and -shm. Only a file that is already
// gone is not an error.
func removeSidecars(path string) error {
	for _, sfx := range walSidecars {
		if err := os.Remove(path + sfx); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// removeFiles deletes path and its sidecars.
func removeFiles(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return removeSidecars(path)
}

// validateRestore checks a staged file is a Tessera database this build can run:
// it has a migration history, an observation log, and takes the current
// migrations without error. Migrating the staged copy here is what startup would
// do to it anyway — doing it before the swap means a failure costs nothing.
// checkStaged is validateRestore; tests replace it to fail the way a full
// disk does.
var checkStaged = validateRestore

func validateRestore(path string, log *slog.Logger) (repaired int, err error) {
	ctx := context.Background()
	if err := sqlite.CheckRestoreFor(ctx, path, release.Version); err != nil {
		return 0, fmt.Errorf("checking the staged database: %w", err)
	}
	st, err := sqlite.Open(path)
	if err != nil {
		return 0, fmt.Errorf("opening the staged database: %w", err)
	}
	defer st.Close()
	n, err := st.AppliedMigrations(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading the staged database: %w", err)
	}
	if n == 0 {
		return 0, fmt.Errorf("%w (no migration history)", sqlite.ErrNotTessera)
	}
	if _, err := st.CountObservations(ctx); err != nil {
		if sqlite.ResultCode(err) == 0 || sqlite.IsPermanent(err) {
			return 0, fmt.Errorf("%w (no observation log: %v)", sqlite.ErrNotTessera, err)
		}
		return 0, fmt.Errorf("reading the staged database: %w", err)
	}
	if err := st.Migrate(ctx); err != nil {
		return 0, fmt.Errorf("migrating the staged database: %w", err)
	}
	logOrphanRepair(log, st.OrphanRepair())
	repaired = st.OrphanRepair().Total()
	// After the repair, so rows a 2.1.2 backup left orphaned are not held
	// against it; only what the repair could not remove refuses it.
	if err := st.CheckForeignKeys(ctx); err != nil {
		return 0, fmt.Errorf("checking the staged database: %w", err)
	}
	// A restore never brings sign-ins with it: a backup made before 2.0 R2
	// (or edited by hand) may still hold sessions. Everyone, including the
	// admin who ran the restore, signs in again afterward.
	if err := st.ClearSessions(ctx); err != nil {
		return 0, fmt.Errorf("clearing sessions from the staged database: %w", err)
	}
	return repaired, nil
}

// hostLabel is this server's short host name, which authenticator apps show
// next to the account so several Tessera servers stay apart.
func hostLabel() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return h
}

func openStore(cfg config.Config) (*sqlite.Store, error) {
	switch cfg.Storage.Driver {
	case "sqlite":
		return sqlite.Open(cfg.Storage.DSN)
	default:
		return nil, Refused(fmt.Errorf("app: unsupported storage driver %q", cfg.Storage.Driver))
	}
}

// Migrate opens the configured store, applies schema migrations, and closes it.
//
// It deliberately does none of what New does after that: no secret key, no
// account bootstrap, no first-run banner or setup token, no collectors. A
// schema upgrade run by hand or from a package script is not a daemon start,
// and announcing FIRST-RUN SETUP from it told the operator to browse to a UI
// that was not running.
//
// When there are migrations to apply, it first checks this version may run
// the database and copies it into backups/ (see upgrade.go). It returns the
// copy and what the 0034 migration repaired, for `tessera migrate` to
// report.
func Migrate(ctx context.Context, cfg config.Config, log *slog.Logger) (MigrateResult, error) {
	// Never migrate under a running daemon: it would go on with a schema it
	// does not know.
	lock, err := lockStore(cfg)
	if err != nil {
		return MigrateResult{}, err
	}
	if lock != nil {
		defer lock.Close()
	}
	var plan *upgradePlan
	if cfg.Storage.Driver == "sqlite" {
		if _, err := prepareDatabase(cfg.Storage.DSN, log); err != nil {
			return MigrateResult{}, err
		}
		if plan, err = checkUpgrade(ctx, cfg.Storage.DSN, log); err != nil {
			return MigrateResult{}, err
		}
	}
	st, err := openStore(cfg)
	if err != nil {
		return MigrateResult{}, storeFailed("open", cfg.Storage.DSN, err)
	}
	defer st.Close()
	res := MigrateResult{NewDatabase: plan == nil}
	if plan != nil && plan.pending {
		if res.Backup, res.BackupSize, err = preUpgradeBackup(ctx, st, plan, log); err != nil {
			return MigrateResult{}, err
		}
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		recordRetry(plan, log)
		return MigrateResult{}, storeFailed("migrate", cfg.Storage.DSN, err)
	}
	clearRetry(plan)
	res.Repair = st.OrphanRepair()
	logOrphanRepair(log, res.Repair)
	log.Info("migrations applied", "driver", cfg.Storage.Driver, "database", logDatabase(cfg.Storage.DSN))
	return res, nil
}

// MigrateResult is what `tessera migrate` reports.
type MigrateResult struct {
	Repair     sqlite.OrphanRepair // what 0034 repaired
	Backup     string              // the pre-upgrade backup, relative to the data directory; "" when nothing was pending
	BackupSize int64
	// NewDatabase is a database with no migration history before this
	// run: a new install, with nothing to back up.
	NewDatabase bool
}

// migrateFailed is a failed migration as the start reports it. One SQLite
// rejects as a bad statement, schema or file (a migration that cannot
// apply to this database) is a config refusal, exit 78: retrying runs the
// same statement on the same file. A full disk, a read-only or busy
// database, or an I/O error stays a plain failure, exit 1, and is retried.
func migrateFailed(err error) error {
	return storeFailed("migrate", "", err)
}

// storeFailed is a failure to open or migrate the database at dsn. A
// permanent SQLite cause is a refusal (exit 78), as for migrateFailed; a
// damaged file or one that is not a database also says how to recover.
func storeFailed(stage, dsn string, err error) error {
	err = fmt.Errorf("app: %s: %w", stage, err)
	if next := damagedNext(dsn, err); next != "" {
		err = fmt.Errorf("%w. %s", err, next)
	}
	if sqlite.IsPermanent(err) {
		return Refused(err)
	}
	return err
}

// damagedNext is the next step for a database SQLite reports damaged
// (SQLITE_CORRUPT) or not a database at all (SQLITE_NOTADB), or "" for any
// other error. Restarting cannot fix either; restoring a copy can.
func damagedNext(dsn string, err error) string {
	switch sqlite.ResultCode(err) {
	case sqlite.CodeCorrupt, sqlite.CodeNotADB:
	default:
		return ""
	}
	return "Next step: " + RecoverySteps(dsn)
}

// RecoverySteps says how to put a damaged database back from a copy,
// naming the copies Tessera itself keeps beside the database file when
// they exist. The damaged file's -wal and -shm move with it: SQLite finds
// a write-ahead log by name and would replay the damaged file's changes
// onto the good copy.
func RecoverySteps(dsn string) string {
	const docs = "The README's \"Recovering a damaged database\" has the commands."
	path, ok := sqlite.DatabaseFile(dsn)
	if !ok || path == "" {
		return "restore a backup. " + docs
	}
	where := "a backup downloaded from Settings → Backup and restore, or one taken with sqlite3 \".backup\""
	if _, err := os.Stat(path + ".prev"); err == nil {
		where = path + ".prev (the database the last restore replaced; move its -wal, if any, to " + path + "-wal with it), or " + where
	}
	return "as root, stop Tessera; move " + path + ", " + path + "-wal and " + path + "-shm aside together, keeping them until the copy works; " +
		"put a good copy in place as " + path + " from " + where + ", with no other -wal or -shm beside it; then start Tessera. " + docs
}

// logOrphanRepair reports what the 0034 migration repaired: counts per
// table and the total, never a row's contents. Nothing is logged when it
// did not run or found nothing.
func logOrphanRepair(log *slog.Logger, r sqlite.OrphanRepair) {
	if !r.Ran || (r.Total() == 0 && r.LeftTotal() == 0) {
		return
	}
	if r.Total() > 0 {
		log.Info("database: repaired rows orphaned while foreign keys were off",
			"rows", r.Total(), "tables", r.Summary())
	}
	if n := r.LeftTotal(); n > 0 {
		log.Warn("database: orphaned rows left in place; their constraint has no ON DELETE action to apply",
			"rows", n, "tables", r.Summary())
	}
}

// Store exposes the underlying store (used by the demo/CLI subcommands).
func (a *App) Store() store.Store { return a.store }

// Reconciler exposes the reconciler (used by the demo/CLI subcommands).
func (a *App) Reconciler() *reconcile.Reconciler { return a.recon }

// Run starts the collectors (each in its own panic-recovering goroutine) and
// then periodically rebuilds the entity layer from the log until ctx is
// canceled, after which it waits for the collectors to stop.
func (a *App) Run(ctx context.Context) error {
	// Bind the API port first: with the port taken, nothing else starts and
	// the process exits non-zero, rather than run unreachable beside the
	// instance that holds it.
	if a.api != nil {
		if err := a.api.Listen(); err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				return portInUse(a.cfg.API.ListenAddr, true)
			}
			return err
		}
	}
	a.log.Info("tessera running", "collectors", len(a.collectors), "reconcile_interval", reconcileInterval)

	// A failed API server stops the daemon: running on without one leaves
	// nothing to sign in to, and exiting non-zero lets systemd restart it
	// and show why.
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	var wg sync.WaitGroup

	// The buffered writer drains collector observations into the store; it flushes
	// remaining buffered rows on shutdown (ctx cancel) before returning.
	wg.Add(1)
	go func() {
		defer wg.Done()
		a.obsBuf.Run(ctx)
	}()

	if a.deviceList != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.deviceList.Run(ctx)
		}()
	}

	for _, c := range a.collectors {
		wg.Add(1)
		go func(c collector.Collector) {
			defer wg.Done()
			a.runCollector(ctx, c)
		}(c)
	}

	if a.api != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.api.ListenAndServe(ctx); err != nil && ctx.Err() == nil {
				a.log.Error("api server stopped with error; shutting down", "err", err)
				stop(&apiFailed{err})
			}
		}()
	}

	// Periodic log compaction bounds the append-only log's growth (§M9).
	if iv := a.cfg.Reconcile.CompactInterval; iv > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.compactLoop(ctx, iv)
		}()
	}

	// Auto-prune: forget devices not seen for N days (opt-in; destructive).
	if a.cfg.Reconcile.ForgetDormantEnabled && a.cfg.Reconcile.ForgetDormantDays > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.pruneLoop(ctx, a.cfg.Reconcile.ForgetDormantDays)
		}()
	}

	// Initial reconcile so entities reflect whatever is already in the log. This
	// also seeds the alert baseline silently (so existing devices don't all fire).
	if _, err := a.recon.Rebuild(ctx); err != nil {
		a.log.Error("initial reconcile failed", "err", err)
	}
	a.trackAvailability(ctx)
	a.processAlerts(ctx)
	a.proposeDecoys(ctx)

	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			var failed *apiFailed
			if errors.As(context.Cause(ctx), &failed) {
				a.log.Info("stopping collectors")
				wg.Wait()
				return failed
			}
			a.log.Info("shutdown signal received, stopping collectors")
			wg.Wait()
			return nil
		case <-ticker.C:
			if _, err := a.recon.Rebuild(ctx); err != nil {
				a.log.Error("reconcile failed", "err", err)
			}
			a.trackAvailability(ctx)
			a.processAlerts(ctx)
			a.proposeDecoys(ctx)
		}
	}
}

// checkTLSFiles loads the operator's certificate and key at startup, so a
// missing or unreadable file stops the start with a message that names it,
// rather than the API failing after everything else has started. With only
// one of the two set, the API serves the self-signed certificate as 2.1.2
// did, and a warning says which setting is missing. The values arrive
// trimmed, so one holding only spaces counts as not set.
func checkTLSFiles(c config.API, log *slog.Logger) error {
	if !c.Enabled || !c.TLS || (c.TLSCertFile == "" && c.TLSKeyFile == "") {
		return nil
	}
	if c.TLSCertFile == "" || c.TLSKeyFile == "" {
		set, missing := "api.tls_cert_file", "api.tls_key_file"
		if c.TLSCertFile == "" {
			set, missing = missing, set
		}
		log.Warn("api: tls: "+set+" is set but "+missing+" is not; serving HTTPS with the self-signed certificate instead. Set both to use your own certificate, or neither to silence this warning",
			"set", set, "missing", missing)
		return nil
	}
	if _, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile); err != nil {
		return fmt.Errorf("api: tls: cannot load api.tls_cert_file and api.tls_key_file: %w", err)
	}
	return nil
}

// apiFailed is the API server stopping on its own while the daemon runs.
type apiFailed struct{ err error }

func (e *apiFailed) Error() string { return "api server failed: " + e.err.Error() }
func (e *apiFailed) Unwrap() error { return e.err }

// processAlerts dispatches notifications for the latest reconcile delta. Failures
// never disrupt the loop.
func (a *App) processAlerts(ctx context.Context) {
	if a.alerts == nil {
		return
	}
	if err := a.alerts.Process(ctx); err != nil && ctx.Err() == nil {
		a.log.Warn("alert processing failed", "err", err)
	}
}

// compactLoop periodically collapses repeated observations so the append-only
// log doesn't grow without bound (pollers re-emit identical facts every cycle).
func (a *App) compactLoop(ctx context.Context, interval time.Duration) {
	// The first pass runs shortly after startup rather than a full interval
	// later. Every settings save and restore restarts the process, so an
	// instance restarted more often than the interval would otherwise never
	// compact at all.
	first := min(compactStartupDelay, interval)
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.compactOnce(ctx)
			t.Reset(interval)
		}
	}
}

// compactStartupDelay lets the first collectors and reconcile settle before the
// first compaction pass.
const compactStartupDelay = 2 * time.Minute

func (a *App) compactOnce(ctx context.Context) {
	// Compaction deletes repeated sightings, including the ones that prove an
	// identifier is shared. A rebuild right before it records every shared
	// identifier in the log first, so none is found between two rebuilds and
	// lost (2.0 E4). If it fails, compaction waits for the next pass.
	if _, err := a.recon.Rebuild(ctx); err != nil {
		a.log.Error("rebuild before log compaction failed; compaction skipped", "err", err)
		return
	}
	if n, err := a.store.CompactLog(ctx); err != nil {
		a.log.Error("log compaction failed", "err", err)
	} else if n > 0 {
		a.log.Info("log compacted", "rows_removed", n)
	}
	// Bound the change-history table the same way (keep the most recent N).
	if n, err := a.store.PruneEvents(ctx, maxEvents); err != nil {
		a.log.Error("event prune failed", "err", err)
	} else if n > 0 {
		a.log.Info("events pruned", "rows_removed", n)
	}
}

// maxEvents caps the change-history table. Events are low-frequency (one row per
// transition), so this holds a deep history while still bounding disk on an
// instance that runs for years.
const maxEvents = 20000

// trackAvailability records an online/offline transition whenever a host's
// reachability flips (online = at least one active address). Runs after every
// reconcile; the table only grows on actual transitions. Uses the same
// "active address" definition as the alerts and metrics, so they stay consistent.
func (a *App) trackAvailability(ctx context.Context) {
	snap, err := a.store.LoadEntities(ctx)
	if err != nil {
		a.log.Error("availability: load entities failed", "err", err)
		return
	}
	last, err := a.store.LatestAvailability(ctx)
	if err != nil {
		a.log.Error("availability: latest lookup failed", "err", err)
		return
	}
	if a.heldAvail == nil {
		a.heldAvail = map[string]bool{}
	}
	hold := func(h entity.Host) bool { return a.holdAbsence(ctx, snap, h) }
	evs := availabilityChanges(snap, last, time.Now().UTC(), hold, a.heldAvail)
	if err := a.store.AppendAvailability(ctx, evs); err != nil {
		a.log.Error("availability: append failed", "err", err)
	}
}

// availabilityChanges returns the availability rows for one reconcile: one
// per host whose online state differs from its last row. An offline that
// collector health holds is skipped (2.0 E6) and remembered in held; when the
// hold ends and the host is still gone, its row is stamped when it was last
// seen, not when the hold ended.
func availabilityChanges(snap entity.Snapshot, last map[string]bool, now time.Time, hold func(entity.Host) bool, held map[string]bool) []entity.AvailabilityEvent {
	online := map[int64]bool{}
	for _, ad := range snap.Addresses {
		if ad.HostID != nil && ad.State == entity.StateActive {
			online[*ad.HostID] = true
		}
	}
	var evs []entity.AvailabilityEvent
	for _, h := range snap.Hosts {
		cur := online[h.ID]
		prev, known := last[h.StableID]
		if known && prev && !cur && hold(h) {
			held[h.StableID] = true
			continue // a collector collapse, not a departure
		}
		at := now
		if held[h.StableID] {
			delete(held, h.StableID)
			if !cur && !h.LastSeen.IsZero() && h.LastSeen.Before(now) {
				at = h.LastSeen.UTC()
			}
		}
		if !known || prev != cur {
			evs = append(evs, entity.AvailabilityEvent{StableID: h.StableID, Online: cur, At: at})
		}
	}
	return evs
}

// pruneLoop periodically forgets devices that haven't been seen on the network
// for the configured number of days (decommissioned hardware, deleted VMs). It
// runs once shortly after start, then hourly (the window is in days, so a coarse
// cadence is plenty).
func (a *App) pruneLoop(ctx context.Context, days int) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	a.pruneDormant(ctx, days)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.pruneDormant(ctx, days)
		}
	}
}

// pruneDormant forgets each host whose newest network observation is older than
// the cutoff. Hosts with no discovery observations (manual/user-created entries)
// are never auto-pruned.
func (a *App) pruneDormant(ctx context.Context, days int) {
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	lastSeen, err := a.store.LastSeenBySubject(ctx)
	if err != nil {
		a.log.Error("auto-prune: last-seen lookup failed", "err", err)
		return
	}
	snap, err := a.store.LoadEntities(ctx)
	if err != nil {
		a.log.Error("auto-prune: load entities failed", "err", err)
		return
	}
	pruned := 0
	for _, h := range snap.Hosts {
		subjects := snap.SubjectsForHost(h.ID)
		var newest time.Time
		seenOnNetwork := false
		for _, sub := range subjects {
			if ts, ok := lastSeen[sub]; ok {
				seenOnNetwork = true
				if ts.After(newest) {
					newest = ts
				}
			}
		}
		if !seenOnNetwork || !newest.Before(cutoff) {
			continue // never observed by a collector, or seen recently
		}
		all, err := store.ForgetSubjectsFor(ctx, a.store, snap, h.ID)
		if err != nil {
			a.log.Error("auto-prune: forget failed", "stable_id", h.StableID, "err", err)
			continue
		}
		if _, err := a.store.ForgetSubjects(ctx, h.StableID, all); err != nil {
			a.log.Error("auto-prune: forget failed", "stable_id", h.StableID, "err", err)
			continue
		}
		a.log.Info("auto-pruned dormant device", "stable_id", h.StableID, "last_seen", newest.Format(time.RFC3339), "dormant_days", days)
		pruned++
	}
	if pruned > 0 {
		if _, err := a.recon.Rebuild(ctx); err != nil {
			a.log.Error("auto-prune: reconcile failed", "err", err)
		}
	}
}

// runCollector runs one collector with its own Sink, recovering any panic at the
// goroutine boundary (§10: no panic crosses into the app).
func (a *App) runCollector(ctx context.Context, c collector.Collector) {
	defer func() {
		if r := recover(); r != nil {
			a.log.Error("collector panicked (recovered)", "name", c.Name(), "panic", r)
		}
	}()
	sink := observation.NewSink(c.Name(), a.obsBuf)
	if err := c.Run(ctx, sink); err != nil && ctx.Err() == nil {
		a.log.Error("collector stopped with error", "name", c.Name(), "err", err)
	}
}

// Close releases resources. Safe to call once after Run returns.
// Close releases the store and the data directory lock. It is safe to call
// more than once (a restart in place closes before the deferred Close runs).
func (a *App) Close() error {
	var err error
	a.closeOnce.Do(func() {
		a.log.Info("closing storage")
		err = a.store.Close()
		a.held.release()
		if a.scratch != nil {
			if rerr := a.scratch.remove(); rerr != nil {
				a.log.Warn("in-memory database: did not remove this run's private directory", "dir", a.scratch.path, "err", rerr)
			}
		}
	})
	return err
}

// reconcileInterval is the M1 fixed cadence for full rebuilds. M2 makes this
// incremental and config-driven.
const reconcileInterval = 30 * time.Second
