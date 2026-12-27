// Command gslbd is the GSLB daemon: an authoritative DNS server whose
// answers follow active health checks.
package main

import (
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BulzN/gslbd/internal/admin"
	"github.com/BulzN/gslbd/internal/anycast"
	"github.com/BulzN/gslbd/internal/config"
	"github.com/BulzN/gslbd/internal/dnsserver"
	"github.com/BulzN/gslbd/internal/dnstap"
	"github.com/BulzN/gslbd/internal/health"
	"github.com/BulzN/gslbd/internal/rrl"
	"github.com/BulzN/gslbd/internal/state"
	"github.com/BulzN/gslbd/internal/telemetry"
	"github.com/BulzN/gslbd/internal/xdpfilter"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gslbd:", err)
		os.Exit(1)
	}
}

func run() error {
	defaultPath := "/etc/gslbd/gslb.yaml"
	if p := os.Getenv("GSLBD_CONFIG"); p != "" { // twelve-factor: config location from the environment
		defaultPath = p
	}
	path := flag.String("config", defaultPath, "configuration file (env GSLBD_CONFIG)")
	check := flag.Bool("check", false, "validate the configuration and exit")
	geo := flag.String("geoip", "", "print the region a client `address` is steered to and exit")
	debug := flag.Bool("debug", false, "debug logging")
	kg := addKeygenFlags()
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	started := time.Now()
	res := resource()
	log := slog.New(telemetry.NewLogHandler(os.Stderr, level, res))
	slog.SetDefault(log)

	cfg, digest, err := load(*path)
	if err != nil {
		return err
	}
	if t := os.Getenv("GSLBD_ADMIN_TOKEN"); t != "" {
		cfg.Lifecycle.AdminToken = t
	}
	if *kg.zone != "" {
		return keygen(kg, cfg)
	}
	if *geo != "" {
		return printSteer(os.Stdout, cfg, *geo)
	}
	if *check {
		printCheckMath(os.Stdout, cfg)
		if err := printGeoIP(os.Stdout, cfg); err != nil {
			return err
		}
		if err := printDNSSEC(os.Stdout, cfg); err != nil {
			return err
		}
		fmt.Println("configuration ok")
		return nil
	}
	setMemoryLimit(log)

	in, err := inherit() // non-nil when started by a SIGUSR2 upgrade
	if err != nil {
		return err
	}
	var inheritedDNS map[string]dnsserver.Sockets
	var admLn net.Listener
	if in != nil {
		inheritedDNS, admLn = in.dns, in.admin
		log.Info("upgrade: serving inherited sockets", "addresses", len(inheritedDNS))
	} else if admLn, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", cfg.Listen.Admin); err != nil {
		return fmt.Errorf("admin %s: %w", cfg.Listen.Admin, err)
	}

	pins, err := state.OpenPins(cfg.Lifecycle.PinsFile)
	if err != nil {
		return err
	}
	d := &daemon{log: log, checker: health.NewChecker(cfg.Health.MaxInFlight, log), resign: make(chan struct{}, 1), pins: pins, token: cfg.Lifecycle.AdminToken, peerDown: map[string]bool{}, shareDown: map[string]bool{}}
	defer d.checker.Close()
	reg := &telemetry.Registry{}
	reg.Register(d.checker.Collect)
	reg.Register(func(add func(telemetry.Metric)) { d.snap.Load().Collect(add) })
	reg.Register(d.collect)
	reg.Register(telemetry.RuntimeCollector)

	// Wait for the first probe round before serving, so the first answers
	// already reflect health. Unprobed backends count as down; fail_open
	// domains still answer while the wait runs out.
	d.seen.Store(digest)
	ready, err := d.apply(cfg, digest)
	if err != nil {
		return err
	}
	select {
	case <-ready:
	case <-time.After(cfg.Health.StartupWait.D()):
		log.Warn("startup wait elapsed before every first probe finished")
	}

	// Before the first answer: a node that was away must not send clients to a
	// machine that was taken out in the meantime.
	d.share(shareStartTimeout)

	opts := dnsserver.Options{
		MaxUDPSize:           cfg.DNS.MaxUDPSize,
		MaxUDPNoCookie:       cfg.DNS.MaxUDPNoCookie,
		MaxTCPConns:          cfg.DNS.MaxTCPConns,
		MaxTCPConnsPerSource: cfg.DNS.MaxTCPConnsPerSource,
		TCPIdle:              cfg.DNS.TCPIdleTimeout.D(),
		NSID:                 []byte(cfg.DNS.NSID),
		ShedAfter:            cfg.DNS.ShedAfter.D(),
	}
	if rl := cfg.RateLimit; rl.ResponsesPerSecond > 0 {
		opts.RateLimit = &rrl.Config{
			PerSecond: rl.ResponsesPerSecond, Window: rl.Window.D(), Slip: *rl.Slip,
			V4Bits: rl.IPv4Prefix, V6Bits: rl.IPv6Prefix, Entries: rl.TableSize,
			Exempt: rl.ExemptPrefixes, Seed: maphash.MakeSeed(),
		}
	}
	if err := cookieSecret(cfg.DNS.CookieSecret, &opts.CookieSecret); err != nil {
		return err
	}
	if prev := cfg.DNS.CookieSecretPrevious; prev != "" {
		if err := cookieSecret(prev, &opts.PrevCookieSecret); err != nil {
			return err
		}
		opts.HasPrevCookie = true
	}
	d.secrets = cookieSecrets{cur: opts.CookieSecret, prev: opts.PrevCookieSecret, hasPrev: opts.HasPrevCookie}
	if cfg.DNS.CookieSecret == "" {
		log.Warn("dns.cookie_secret not set: using a random one, so server cookies do not survive a restart or move between anycast instances (RFC 9018 4.4)")
	}
	dns := dnsserver.New(&d.snap, opts, log)
	if a := cfg.Dnstap.Address; a != "" {
		tap := dnstap.New(a, cfg.Dnstap.Identity, "gslbd "+serviceVersion(res), log)
		// Deferred before dns.Close, so it runs after it: the hub hands its
		// last batches to the tap before the tap sends STOP.
		defer tap.Close()
		dns.QueryLog().SetTap(tap)
		reg.Register(tap.Collect)
		log.Info("dnstap export", "address", a)
	}
	// From the first answer on, a signal must not simply end the process: by
	// default SIGHUP and SIGTERM do. They are handled once everything runs.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGHUP, sigUpgrade, syscall.SIGINT, syscall.SIGTERM)
	if err := dns.Start(cfg.Listen.DNS, inheritedDNS); err != nil {
		return err
	}
	defer dns.Close()
	reg.Register(dns.Collect)

	if cfg.XDP.Interface != "" {
		c := xdpConfig(cfg, &d.secrets)
		if in != nil {
			c.Old = in.xdp
		}
		defer d.detachXDP(dns)
		if err := d.attachXDP(c, dns); err != nil {
			return fmt.Errorf("xdp: %w", err)
		}
		reg.Register(func(add func(telemetry.Metric)) {
			if f := d.xdp.Load(); f != nil {
				f.Collect(add)
			}
		})
	} else if in != nil && in.xdp != nil {
		_ = in.xdp.File.Close() // the filter goes with the old process
	}
	reg.Register(dns.QueryLog().Collect)

	expCtx, stopExport := context.WithCancel(context.Background())
	exportDone := make(chan struct{})
	if e := cfg.Telemetry.OTLPEndpoint; e != "" {
		exp := &telemetry.Exporter{
			URL: strings.TrimSuffix(e, "/") + "/v1/metrics", Interval: cfg.Telemetry.ExportInterval.D(),
			Gather: reg.Gather, Resource: res, Start: started, Log: log,
		}
		go func() { exp.Run(expCtx); close(exportDone) }()
		log.Info("otlp metrics export", "url", exp.URL, "interval", exp.Interval)
	} else {
		close(exportDone)
	}
	defer func() { stopExport(); <-exportDone }() // final flush on exit

	stopQuorum := make(chan struct{})
	go d.quorumLoop(stopQuorum)
	go d.shareLoop(stopQuorum)
	defer close(stopQuorum)

	var isReady atomic.Bool
	isReady.Store(true)
	// Request contexts derive from baseCtx, cancelled at shutdown, so
	// long-lived streams (the query log) end instead of holding it up.
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	adm := &http.Server{
		BaseContext: func(net.Listener) context.Context { return baseCtx },
		Handler: admin.Handler(admin.Options{
			Snap: &d.snap, Registry: reg, Ready: &isReady, Live: dnsSelfCheck(dns, cfg),
			Generations: d.generations, Use: d.use, QueryLog: dns.QueryLog(), Pins: pins, Log: log,
			Token: cfg.Lifecycle.AdminToken, Who: cfg.Lifecycle.AdminName,
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := adm.Serve(admLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("admin server", "err", err)
		}
	}()
	stopDNSSEC := make(chan struct{})
	defer close(stopDNSSEC)
	go d.dnssecLoop(stopDNSSEC)
	var speaker *anycast.Speaker
	if ac := cfg.Anycast; len(ac.PrefixList) > 0 {
		tun, err := anycast.OpenTUN(ac.Table, ac.PrefixList)
		if err != nil {
			return err
		}
		defer func() { _ = tun.Close() }() // also on a crash: the kernel deletes the device and its routes
		speaker = anycast.NewSpeaker(tun, ac.PrefixList, log)
		reg.Register(speaker.Collect)
		checks := speaker.Checker(ac.Interval.D(), isReady.Load, dnsSelfCheck(dns, cfg))
		// One check before reporting ready, so in a SIGUSR2 upgrade this
		// process's routes are in before the old process takes its out.
		checks.Step(context.Background())
		actx, stopAnycast := context.WithCancel(context.Background())
		defer stopAnycast()
		go checks.Run(actx)
		log.Info("anycast", "device", tun.Name(), "table", ac.Table, "prefixes", ac.PrefixList, "announced", speaker.Announced())
	}
	log.Info("gslbd started", "admin", admLn.Addr().String(), "domains", len(cfg.Domains), "pid", os.Getpid(), "fips140", fips140.Enabled())
	in.signalReady()

	var watch <-chan time.Time
	if wi := cfg.Lifecycle.WatchInterval.D(); wi > 0 {
		t := time.NewTicker(wi)
		defer t.Stop()
		watch = t.C
	}
loop:
	for {
		var sig os.Signal
		select {
		case sig = <-sigs:
		case <-watch:
			if raw, err := os.ReadFile(*path); err == nil && digestOf(raw) != d.seenDigest() {
				log.Info("configuration file changed; reloading")
				d.reload(*path, cfg)
			}
			continue
		}
		switch sig {
		case syscall.SIGHUP:
			d.reload(*path, cfg)
		case sigUpgrade:
			log.Info("upgrade: starting the new binary with our sockets")
			// The new process puts its program in the place of ours. A receive
			// queue has one AF_XDP socket, so ours go first.
			f := d.xdp.Load()
			if f != nil && cfg.XDP.Bypass {
				f.NoSockets()
				dns.StopBypass()
			}
			if err := upgrade(dns, admLn, f, time.Minute); err != nil {
				log.Error("upgrade failed; still serving", "err", err)
				if f != nil {
					// The new process may have got as far as replacing the program.
					d.xdp.Store(nil)
					c := f.Config()
					var err error
					if c.Old, err = f.Attachment(); err == nil {
						err = d.attachXDP(c, dns)
					}
					if err != nil {
						log.Error("xdp: re-attach after the failed upgrade", "err", err, "filter", d.xdp.Load() != nil)
					}
					_ = f.Close()
				}
				continue
			}
			log.Info("upgrade: new process is serving; exiting")
			break loop
		default:
			isReady.Store(false)
			if speaker != nil {
				speaker.Stop() // the network moves resolvers away while we still answer
			}
			if dl := cfg.Lifecycle.ShutdownDelay.D(); dl > 0 {
				// Keep answering while load balancers notice /readyz failing.
				log.Info("shutting down after the drain delay", "signal", sig.String(), "delay", dl)
				time.Sleep(dl)
			}
			log.Info("shutting down", "signal", sig.String())
			break loop
		}
	}

	isReady.Store(false)
	cancelBase()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := adm.Shutdown(ctx); err != nil {
		_ = adm.Close() // a client that stopped reading must not delay exit
	}
	return nil
}

// daemon owns the published snapshot. apply runs on the main goroutine only,
// so writers need no lock; readers only ever see complete snapshots.
// daemon owns the published snapshot and the retained configuration
// generations. Like Vinyl's vcl.load / vcl.use, every applied configuration
// is kept, compiled and checked, so switching back to a previous one is
// instant and needs no file. mu serialises SIGHUP reloads with API calls.
type daemon struct {
	log        *slog.Logger
	checker    *health.Checker
	snap       atomic.Pointer[state.Snapshot]
	reloads    [2]atomic.Uint64                 // applied, rejected
	peerReads  [2]atomic.Uint64                 // quorum reads of a peer: ok, failed
	peerDown   map[string]bool                  // peers whose last read failed; quorumLoop only
	shareReads [2]atomic.Uint64                 // reads of a peer's overrides: ok, failed
	shareDown  map[string]bool                  // peers whose last such read failed; shareLoop only
	token      string                           // the admin token, fixed at start
	xdp        atomic.Pointer[xdpfilter.Filter] // nil when off or handed over
	secrets    cookieSecrets                    // the DNS server's cookie secrets, fixed at start
	resign     chan struct{}                    // wakes the DNSSEC loop when a snapshot is applied
	pins       *state.Pins                      // operator overrides, shared by every generation
	seen       atomic.Value                     // digest of the configuration file last read

	mu     sync.Mutex
	gen    uint64       // last generation id handed out
	gens   []generation // newest last, at most keepGenerations
	active uint64
}

const keepGenerations = 5

type generation struct {
	id      uint64
	loaded  time.Time
	digest  string // sha256 of the source file, for "what is running?"
	answers string // config.Digest
	cfg     *config.Config
}

func (d *daemon) collect(add func(telemetry.Metric)) {
	attr := func(v string) []telemetry.Attr { return []telemetry.Attr{{Key: "result", Value: v}} }
	add(telemetry.Metric{Name: "gslb.config.reloads", Unit: "{reload}", Help: "Configuration reloads by result.", Kind: telemetry.Sum,
		Points: []telemetry.Point{{Attrs: attr("applied"), Value: int64(d.reloads[0].Load())}, {Attrs: attr("rejected"), Value: int64(d.reloads[1].Load())}}}) //nolint:gosec // small
	add(telemetry.Metric{Name: "gslb.quorum.peer_reads", Unit: "{read}", Help: "Reads of a peer's probe verdicts (health.peers) by result. A failed read is an abstention.", Kind: telemetry.Sum,
		Points: []telemetry.Point{{Attrs: attr("ok"), Value: int64(d.peerReads[0].Load())}, {Attrs: attr("failed"), Value: int64(d.peerReads[1].Load())}}}) //nolint:gosec // small
	add(telemetry.Metric{Name: "gslb.config.info", Unit: "1", Help: "Always 1. The digest covers what decides the answers (zones, domains, records, checks, topology), so nodes that should answer alike have the same one.", Kind: telemetry.Gauge,
		Points: []telemetry.Point{{Attrs: []telemetry.Attr{{Key: "digest", Value: d.running().answers}}, Value: 1}}})
	add(telemetry.Metric{Name: "gslb.override.peer_reads", Unit: "{read}", Help: "Reads of a peer's operator overrides (health.share_overrides) by result.", Kind: telemetry.Sum,
		Points: []telemetry.Point{{Attrs: attr("ok"), Value: int64(d.shareReads[0].Load())}, {Attrs: attr("failed"), Value: int64(d.shareReads[1].Load())}}}) //nolint:gosec // small
}

// apply makes cfg the running configuration as a new generation.
func (d *daemon) apply(cfg *config.Config, digest string) (<-chan struct{}, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ready, err := d.activate(cfg, d.gen+1)
	if err != nil {
		return nil, err
	}
	d.gen++
	d.gens = append(d.gens, generation{id: d.gen, loaded: time.Now(), digest: digest, answers: cfg.Digest(), cfg: cfg})
	if len(d.gens) > keepGenerations {
		d.gens = d.gens[1:]
	}
	return ready, nil
}

// use switches back (or forward) to a retained generation.
func (d *daemon) use(id uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, g := range d.gens {
		if g.id == id {
			_, err := d.activate(g.cfg, id)
			if err == nil {
				d.log.Info("configuration generation switched", "generation", id)
			}
			return err
		}
	}
	return fmt.Errorf("generation %d is not retained", id)
}

// generations lists the retained generations for the admin API.
func (d *daemon) generations() []admin.Generation {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]admin.Generation, 0, len(d.gens))
	for _, g := range d.gens {
		out = append(out, admin.Generation{ID: g.id, LoadedAt: g.loaded, SHA256: g.digest, Domains: len(g.cfg.Domains), Active: g.id == d.active})
	}
	return out
}

// activate builds and publishes cfg as generation id. Health probes are
// synced, so targets common to both configurations keep their state.
func (d *daemon) activate(cfg *config.Config, id uint64) (<-chan struct{}, error) {
	if l, m := cfg.ProbeConcurrency(), cfg.Health.MaxInFlight; l > float64(m) {
		d.log.Warn("health checker undersized: probes will queue and detection will slow; raise health.max_in_flight",
			"probes_in_flight_worst_case", int(l+0.5), "max_in_flight", m)
	}
	for _, a := range cfg.Advice() {
		// Quote so a newline in operator configuration cannot forge a second log line.
		d.log.Warn("configuration advice", "detail", strconv.Quote(a)) //nolint:gosec // G706, operator configuration, quoted
	}
	if cfg.Health.ShareOverrides && len(d.token) < admin.MinSharedToken {
		return nil, fmt.Errorf("health.share_overrides: needs an admin token of at least %d characters, the same on every node (openssl rand -hex 16)", admin.MinSharedToken)
	}
	statuses, ready := d.checker.Sync(state.Targets(cfg))
	on := len(cfg.Health.Peers) > 0
	for _, st := range statuses {
		st.UseQuorum(on)
	}
	s, err := state.BuildPinned(cfg, statuses, d.pins, id)
	if err != nil {
		return nil, err
	}
	d.snap.Store(s)
	d.pins.Share(cfg.Health.ShareOverrides)
	select {
	case d.resign <- struct{}{}: // the new snapshot's keys may have earlier events
	default:
	}
	d.active = id
	return ready, nil
}

func (d *daemon) seenDigest() string {
	s, _ := d.seen.Load().(string)
	return s
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func (d *daemon) reload(path string, running *config.Config) {
	if raw, err := os.ReadFile(path); err == nil {
		d.seen.Store(digestOf(raw)) // a rejected file is not retried until it changes
	}
	cfg, digest, err := load(path)
	if err != nil {
		d.reloads[1].Add(1)
		d.log.Error("reload rejected, keeping the running configuration", "err", err)
		return
	}
	if fmt.Sprint(cfg.Listen) != fmt.Sprint(running.Listen) {
		d.log.Warn("listen addresses changed; restart to apply them")
	}
	if _, err := d.apply(cfg, digest); err != nil {
		d.reloads[1].Add(1)
		d.log.Error("reload failed", "err", err)
		return
	}
	d.reloads[0].Add(1)
	if cfg.XDP.Interface != running.XDP.Interface {
		d.log.Warn("xdp.interface changed; restart to apply it")
	} else if f := d.xdp.Load(); f != nil {
		has := f.Config()
		if cfg.XDP.Mode != has.Mode {
			d.log.Warn("xdp.mode changed; restart to apply it")
		}
		if cfg.XDP.Bypass && !has.Bypass {
			d.log.Warn("xdp.bypass turned on; restart to apply it")
		}
		if err := f.Update(xdpConfig(cfg, &d.secrets)); err != nil {
			d.log.Error("xdp: update", "err", err)
		}
	}
	d.log.Info("configuration reloaded", "generation", d.snap.Load().Generation, "domains", len(cfg.Domains), "sha256", digest)
}

// load reads and validates a configuration and returns its source digest.
func load(path string) (*config.Config, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	cfg, err := config.LoadSource(path, raw)
	if err != nil {
		return nil, "", err
	}
	return cfg, digestOf(raw), nil
}
