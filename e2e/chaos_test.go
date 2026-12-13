package e2e

// Chaos suite: faults injected from outside the binary, as an operator's
// worst day would deliver them. Each test states what must hold. "Critical
// error" means: a crash, a hang, a data race, a wrong answer (an address
// that is not configured), a failed query that the configuration says must
// be answered, unbounded growth (goroutines, probes, memory), or failing to
// recover once the fault stops.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// load sends A queries for name from workers until halt. Every answer must
// be NOERROR with exactly one address from allowed (nil: any).
type load struct {
	ok, failed atomic.Int64
	mu         sync.Mutex
	first      string
	lastFail   time.Duration // since start, of the latest failure
	start      time.Time
	min        int64 // answers below which the load "did not run"; default 500
	stop       chan struct{}
	wg         sync.WaitGroup
}

func startLoad(addr, name string, workers int, allowed map[string]bool) *load {
	l := &load{stop: make(chan struct{}), start: time.Now()}
	for range workers {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			c := &dns.Client{Net: "udp", Timeout: time.Second}
			for {
				select {
				case <-l.stop:
					return
				default:
				}
				r, _, err := c.Exchange(q(name, dns.TypeA), addr)
				if err == nil {
					a := addrs(r)
					switch {
					case r.Rcode != dns.RcodeSuccess || len(a) != 1:
						err = fmt.Errorf("bad answer: %v", r)
					case allowed != nil && !allowed[a[0]]:
						err = fmt.Errorf("answered %s, which is not configured", a[0])
					}
				}
				if err != nil {
					l.failed.Add(1)
					l.mu.Lock()
					if l.first == "" {
						l.first = err.Error()
					}
					l.lastFail = time.Since(l.start)
					l.mu.Unlock()
					continue
				}
				l.ok.Add(1)
			}
		}()
	}
	return l
}

// halt stops the load and requires zero failures and real traffic.
func (l *load) halt(t *testing.T, what string) {
	t.Helper()
	close(l.stop)
	l.wg.Wait()
	t.Logf("%s: %d queries answered, %d failed (last failure at +%v)", what, l.ok.Load(), l.failed.Load(), l.lastFail)
	if l.failed.Load() != 0 {
		t.Fatalf("%s: %d queries failed; first: %s", what, l.failed.Load(), l.first)
	}
	if min := max(l.min, 1); l.min == 0 && l.ok.Load() < 500 || l.min > 0 && l.ok.Load() < min {
		t.Fatalf("%s: only %d queries answered; the load did not run", what, l.ok.Load())
	}
}

// flapper flips backends between healthy and failing at random intervals.
func flapper(backends []*backend, stop <-chan struct{}) *sync.WaitGroup {
	var wg sync.WaitGroup
	for _, b := range backends {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					b.setStatus(http.StatusOK)
					return
				case <-time.After(time.Duration(20+mrand.IntN(60)) * time.Millisecond):
				}
				if mrand.IntN(2) == 0 {
					b.setStatus(http.StatusServiceUnavailable)
				} else {
					b.setStatus(http.StatusOK)
				}
			}
		}()
	}
	return &wg
}

func flapConfig(t *testing.T, base string, n int) (string, []*backend, map[string]bool) {
	var bs []*backend
	var ys []string
	allowed := map[string]bool{}
	for i := range n {
		b := newBackend(t, fmt.Sprintf("127.0.4.%d", i+1))
		bs = append(bs, b)
		ys = append(ys, b.yaml(""))
		allowed[b.IP] = true
	}
	cfg := zone + "checks: {web: {type: http, path: /h, interval: 50ms, timeout: 40ms, rise: 1, fall: 1}}\n" +
		"domains:\n  - name: app.gslb.test\n    check: web\n    backends: [" + strings.Join(ys, ", ") + "]\n" + base
	return cfg, bs, allowed
}

// TestChaosFlapStorm: every backend flaps every 20-80ms for 4s under load.
// A fail_open domain must answer every query, only with configured
// addresses; transition logs must stay rate limited; nothing may leak.
func TestChaosFlapStorm(t *testing.T) {
	cfg, bs, allowed := flapConfig(t, "", 6)
	d := startDaemon(t, cfg)
	goroutines := d.metric("go_goroutine_count")

	stop := make(chan struct{})
	l := startLoad(d.DNS, "app.gslb.test", 16, allowed)
	wg := flapper(bs, stop)
	time.Sleep(4 * time.Second)
	close(stop)
	wg.Wait()
	l.halt(t, "flap storm")

	d.waitUp(5*time.Second, true, bs[0].IP, bs[1].IP, bs[2].IP, bs[3].IP, bs[4].IP, bs[5].IP)
	logs := d.logs.String()
	if n := strings.Count(logs, `"Body":"health changed"`); n > 6*5 {
		t.Fatalf("%d health transition log lines for 6 targets: the rate limit (5/target/min) failed", n)
	}
	if after := d.metric("go_goroutine_count"); after > goroutines+10 {
		t.Fatalf("goroutines grew from %v to %v", goroutines, after)
	}
	d.stop(5 * time.Second)
}

// pathological backends, the kinds a real fleet produces.
func halfOpen(t *testing.T, ip string) int { // accepts, never answers
	return rawServer(t, ip, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
}

func slowloris(t *testing.T, ip string) int { // answers one byte per 100ms
	return rawServer(t, ip, func(c net.Conn) {
		for _, b := range []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") {
			if _, err := c.Write([]byte{b}); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
}

func resetter(t *testing.T, ip string) int { // accepts, then resets
	return rawServer(t, ip, func(c net.Conn) { _ = c.(*net.TCPConn).SetLinger(0) })
}

func hugeBody(t *testing.T, ip string) int { // healthy, but streams 64 MiB
	return rawServer(t, ip, func(c net.Conn) {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 67108864\r\n\r\n"))
		buf := make([]byte, 64<<10)
		for range 1024 {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	})
}

func rawServer(t *testing.T, ip string, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestChaosPathologicalBackends: hanging, trickling, resetting, redirecting
// and erroring backends must all be judged down within their timeouts, a
// healthy 64 MiB responder up, and 32 hanging targets saturating the probe
// semaphore must only slow detection as far as Little's law predicts.
func TestChaosPathologicalBackends(t *testing.T) {
	healthy, victim, redirect, failing := newBackend(t, "127.0.5.1"), newBackend(t, "127.0.5.2"), newBackend(t, "127.0.5.3"), newBackend(t, "127.0.5.4")
	redirect.setStatus(http.StatusFound)
	failing.setStatus(http.StatusInternalServerError)
	patho := []string{
		healthy.yaml(""), redirect.yaml(""), failing.yaml(""),
		fmt.Sprintf("{addr: 127.0.5.10, port: %d}", halfOpen(t, "127.0.5.10")),
		fmt.Sprintf("{addr: 127.0.5.11, port: %d}", slowloris(t, "127.0.5.11")),
		fmt.Sprintf("{addr: 127.0.5.12, port: %d}", resetter(t, "127.0.5.12")),
		fmt.Sprintf("{addr: 127.0.5.13, port: %d}", hugeBody(t, "127.0.5.13")),
	}
	var pressure []string
	for i := range 32 {
		ip := fmt.Sprintf("127.0.6.%d", i+1)
		pressure = append(pressure, fmt.Sprintf("{addr: %s, port: %d}", ip, halfOpen(t, ip)))
	}
	const (
		interval, timeout = 200 * time.Millisecond, 100 * time.Millisecond
		fall, maxInFlight = 2, 4
	)
	targets := len(patho) + len(pressure) + 2
	d := startDaemon(t, zone+fmt.Sprintf(`health: {max_in_flight: %d}
checks: {web: {type: http, path: /, expect: "200-299", interval: %v, timeout: %v, rise: 1, fall: %d}}
domains:
  - name: patho.gslb.test
    check: web
    backends: [%s]
  - name: pressure.gslb.test
    check: web
    backends: [%s]
  - name: victim.gslb.test
    check: web
    backends: [%s, {addr: 127.0.5.5, port: %d, priority: 1}]
`, maxInFlight, interval, timeout, fall, strings.Join(patho, ", "), strings.Join(pressure, ", "), victim.yaml(""), newBackend(t, "127.0.5.5").Port))
	if !strings.Contains(d.logs.String(), "health checker undersized") {
		t.Fatal("gslbd should warn that 32 hanging targets overload max_in_flight 4")
	}

	d.waitUp(10*time.Second, true, healthy.IP, "127.0.5.13", victim.IP)
	d.waitUp(10*time.Second, false, redirect.IP, failing.IP, "127.0.5.10", "127.0.5.11", "127.0.5.12")

	// Little's law: with every hanging probe holding a slot for the full
	// timeout, each target gets a slot about every targets*timeout/M.
	cycle := max(interval*11/10, time.Duration(targets)*timeout/maxInFlight)
	bound := time.Duration(fall)*cycle + timeout
	victim.setStatus(http.StatusServiceUnavailable)
	start := time.Now()
	d.waitUp(10*time.Second, false, victim.IP)
	took := time.Since(start)
	t.Logf("victim detected in %v; Little's-law bound %v (cycle %v for %d targets, max_in_flight %d)", took, bound, cycle, targets, maxInFlight)
	if took > bound*3/2 {
		t.Fatalf("detection %v exceeds 1.5x the predicted bound %v", took, bound)
	}
	if v := d.metric(`gslb_health_checks_total{result="local_error"}`); v != 0 {
		t.Fatalf("%v probes blamed on local errors", v)
	}
	d.stop(10 * time.Second)
}

// TestChaosGarbageAndOverload: a steady stream of garbage over UDP and TCP
// never costs a valid query; then a flood far beyond capacity, after which
// the server must recover fully (overload may drop, it must not break).
func TestChaosGarbageAndOverload(t *testing.T) {
	d := startDaemon(t, staticConfig())
	stop := make(chan struct{})
	var junk sync.WaitGroup
	spray := func(rate time.Duration) {
		defer junk.Done()
		u, err := net.Dial("udp", d.DNS)
		if err != nil {
			return
		}
		defer u.Close()
		buf := make([]byte, 512)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n := 1 + mrand.IntN(len(buf))
			_, _ = rand.Read(buf[:n])
			_, _ = u.Write(buf[:n])
			if rate > 0 {
				time.Sleep(rate)
			}
		}
	}
	tcpJunk := func() {
		defer junk.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			c, err := net.DialTimeout("tcp", d.DNS, time.Second)
			if err != nil {
				continue
			}
			buf := make([]byte, 1+mrand.IntN(300))
			_, _ = rand.Read(buf)
			_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = c.Write(buf)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}
	for range 4 {
		junk.Add(1)
		go spray(50 * time.Microsecond) // ~80K junk packets/s in total
	}
	for range 2 {
		junk.Add(1)
		go tcpJunk()
	}
	l := startLoad(d.DNS, "app.gslb.test", 8, map[string]bool{"192.0.2.1": true, "192.0.2.2": true})
	time.Sleep(3 * time.Second)
	l.halt(t, "valid queries under garbage")

	// Flood: unpaced senders on every core, for 1s.
	for range 2 * runtimeCPUs() {
		junk.Add(1)
		go spray(0)
	}
	time.Sleep(time.Second)
	close(stop)
	junk.Wait()

	// Overload may drop packets: queries that arrive while the socket
	// buffers are still full of flood are lost (the kernel's UDP
	// RcvbufErrors). Recovery means: the backlog drains quickly, and from
	// then on nothing fails.
	before := udpCounters(t)["RcvbufErrors"]
	start, streak := time.Now(), 0
	c := &dns.Client{Net: "udp", Timeout: 50 * time.Millisecond}
	for streak < 200 {
		if _, _, err := c.Exchange(q("app.gslb.test", dns.TypeA), d.DNS); err != nil {
			streak = 0
		} else {
			streak++
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("no recovery within 5s of the flood ending")
		}
	}
	t.Logf("recovered %v after the flood (200 consecutive answers); kernel RcvbufErrors so far %d", time.Since(start), before)
	l = startLoad(d.DNS, "app.gslb.test", 8, map[string]bool{"192.0.2.1": true, "192.0.2.2": true})
	time.Sleep(2 * time.Second)
	l.halt(t, "after recovery")
	if v := d.metric("gslb_dns_dropped_total"); v == 0 {
		t.Fatal("garbage was not counted as dropped")
	}
	d.stop(5 * time.Second)
}

func runtimeCPUs() int {
	n := 0
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		n = strings.Count(string(b), "processor\t:")
	}
	return max(n, 2)
}

// TestChaosTCPExhaustion: 3x max_tcp_conns idle connections. UDP is
// unaffected, the excess is shed (closed, not queued), and capacity comes
// back after the idle timeout.
func TestChaosTCPExhaustion(t *testing.T) {
	d := startDaemon(t, strings.Replace(staticConfig(), "dns: {tcp_idle_timeout: 300ms}", "dns: {tcp_idle_timeout: 2s, max_tcp_conns: 64}", 1))

	l := startLoad(d.DNS, "app.gslb.test", 8, nil)
	var conns []net.Conn
	for range 192 {
		c, err := net.Dial("tcp", d.DNS)
		if err != nil {
			continue
		}
		conns = append(conns, c)
	}
	time.Sleep(500 * time.Millisecond)
	shed := 0
	for _, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
			shed++
		}
	}
	l.halt(t, "UDP during TCP exhaustion")
	if shed < 100 {
		t.Fatalf("only %d of 192 connections shed with max_tcp_conns 64", shed)
	}
	if v := d.metric(`gslb_dns_dropped_total{reason="tcp_capacity"}`); v < 100 {
		t.Fatalf("tcp_capacity drops = %v", v)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	eventually(t, 5*time.Second, "TCP capacity back", func() error {
		c := &dns.Client{Net: "tcp", Timeout: time.Second}
		_, _, err := c.Exchange(q("app.gslb.test", dns.TypeA), d.DNS)
		return err
	})
	d.stop(5 * time.Second)
}

// TestChaosReloadStormAndUpgrade: 40 SIGHUPs (valid, invalid, adding and
// removing domains) and a SIGUSR2 upgrade, while backends flap and load
// runs. No query to the stable fail_open domain may fail; probes and
// goroutines must match the final configuration afterwards.
func TestChaosReloadStormAndUpgrade(t *testing.T) {
	base, bs, allowed := flapConfig(t, "", 4)
	extra := "  - name: extra%d.gslb.test\n    check: web\n    backends: [{addr: 127.0.7.%d, port: %d}]\n"
	d := startDaemon(t, base)
	goroutines := d.metric("go_goroutine_count")

	stop := make(chan struct{})
	l := startLoad(d.DNS, "app.gslb.test", 16, allowed)
	wg := flapper(bs, stop)
	pid := d.status().PID
	hup := func(cfg string) { // the target process changes after the upgrade
		d.writeConfig(d.listen + cfg)
		if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
			t.Fatalf("SIGHUP %d: %v", pid, err)
		}
	}
	valid := 0
	for i := range 40 {
		switch i % 4 {
		case 0, 1:
			hup(base + fmt.Sprintf(extra, i, i+1, newBackend(t, fmt.Sprintf("127.0.7.%d", i+1)).Port))
			valid++
		case 2:
			hup(base + "domains: [this is broken")
		case 3:
			hup(base)
			valid++
		}
		time.Sleep(40 * time.Millisecond)
		if i == 20 {
			old := pid
			_ = syscall.Kill(old, syscall.SIGUSR2)
			eventually(t, 30*time.Second, "upgrade", func() error {
				if pid = d.status().PID; pid == old {
					return fmt.Errorf("still pid %d", pid)
				}
				return nil
			})
			<-d.done
			if d.waitErr != nil {
				t.Fatalf("pre-upgrade process exited with %v", d.waitErr)
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
		}
	}
	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()
	l.halt(t, "reload storm + upgrade")

	// The upgraded process serves; the final config (i=39 is "base") has
	// exactly the 4 flapping targets.
	eventually(t, 5*time.Second, "probes match the final config", func() error {
		if v := d.metric("gslb_health_targets"); v != 4 {
			return fmt.Errorf("gslb_health_targets = %v", v)
		}
		return nil
	})
	if after := d.metric("go_goroutine_count"); after > goroutines+10 {
		t.Fatalf("goroutines grew from %v to %v", goroutines, after)
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	if ws := waitExit(t, pid, 10*time.Second); ws.ExitStatus() != 0 {
		t.Fatalf("upgraded process exited with %v", ws)
	}
	if strings.Contains(d.logs.String(), "DATA RACE") {
		t.Fatal("data race")
	}
	t.Logf("%d valid reloads, 10 rejected, 1 upgrade", valid)
}

// TestChaosKillRestart: SIGKILL under load (no graceful path at all). A
// restart on the same ports must work at once and be ready quickly; the
// only failures allowed are during the gap when no process exists.
func TestChaosKillRestart(t *testing.T) {
	cfg := zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	admin := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	d := startDaemonAt(t, cfg, dnsAddr, admin)
	_ = d.cmd.Process.Kill()
	<-d.done
	start := time.Now()
	d = startDaemonAt(t, cfg, dnsAddr, admin)
	ready := time.Since(start)
	t.Logf("restart after SIGKILL ready in %v", ready)
	if ready > 3*time.Second {
		t.Fatalf("restart took %v", ready)
	}
	l := startLoad(d.DNS, "app.gslb.test", 8, map[string]bool{"192.0.2.1": true})
	time.Sleep(time.Second)
	l.halt(t, "after restart")
	d.stop(5 * time.Second)
}

// TestChaosStarvation: one CPU for gslbd, a 64 MiB memory limit, 5,000
// domains, and the host's CPUs saturated by other work. Queries must still
// all be answered, and memory must stay within the limit.
func TestChaosStarvation(t *testing.T) {
	var cfg strings.Builder
	cfg.WriteString(zone + "domains:\n")
	for i := range 5000 {
		fmt.Fprintf(&cfg, "  - name: d%d.gslb.test\n    backends: [{addr: 192.0.2.%d}, {addr: \"2001:db8::%x\"}]\n", i, 1+i%250, i+1)
	}
	cfg.WriteString("  - name: app.gslb.test\n    backends: [{addr: 192.0.2.1}]\n")
	d := startDaemonWith(t, cfg.String(), func(c *exec.Cmd) {
		c.Env = append(os.Environ(), "GOMAXPROCS=1", "GOMEMLIMIT=64MiB")
	})
	stop := make(chan struct{})
	var hogs sync.WaitGroup
	for range runtimeCPUs() {
		hogs.Add(1)
		go func() {
			defer hogs.Done()
			x := 1.0
			for {
				select {
				case <-stop:
					return
				default:
					for range 10000 {
						x = math.Sqrt(x + 1)
					}
				}
			}
		}()
	}
	l := startLoad(d.DNS, "app.gslb.test", 4, map[string]bool{"192.0.2.1": true})
	time.Sleep(3 * time.Second)
	close(stop)
	hogs.Wait()
	l.halt(t, "1 CPU, 64MiB, 5000 domains, saturated host")
	if used := d.metric("go_memory_used_bytes"); used > 64<<20 {
		t.Fatalf("go.memory.used %v exceeds the 64 MiB limit", used)
	}
	d.stop(5 * time.Second)
}

// TestChaosFDExhaustion: gslbd runs with a tiny file descriptor limit, so
// many health probes hit EMFILE. Those are the prober's problem, not the
// backends': no healthy backend may be marked down, and DNS keeps working.
func TestChaosFDExhaustion(t *testing.T) {
	var bs []*backend
	var ys []string
	for i := range 30 {
		b := newBackend(t, fmt.Sprintf("127.0.8.%d", i+1))
		// Each probe holds its socket for 25 ms, so the 30 first probes
		// (started together) always overlap and exceed the fd limit; a
		// backend answering in microseconds made exhaustion a scheduling
		// race. 25 ms leaves 65 ms of the 90 ms timeout for CPU contention:
		// 50 ms left too little under the race detector in the full suite.
		b.delay.Store(int64(25 * time.Millisecond))
		bs = append(bs, b)
		ys = append(ys, b.yaml(""))
	}
	cfg := zone + "health: {max_in_flight: 64}\nchecks: {web: {type: http, path: /h, interval: 100ms, timeout: 90ms, rise: 1, fall: 1}}\n" +
		"domains:\n  - name: app.gslb.test\n    check: web\n    backends: [" + strings.Join(ys, ", ") + "]\n"
	d := startDaemonWith(t, cfg, func(c *exec.Cmd) {
		c.Env = append(os.Environ(), "GOMAXPROCS=2")
		c.Args = append([]string{"sh", "-c", `ulimit -n 30 && exec "$0" "$@"`}, c.Args...)
		c.Path = "/bin/sh"
	})
	eventually(t, 10*time.Second, "EMFILE probes counted as local errors", func() error {
		if v := d.metric(`gslb_health_checks_total{result="local_error"}`); v == 0 {
			return fmt.Errorf("no local errors yet")
		}
		return nil
	})
	l := startLoad(d.DNS, "app.gslb.test", 4, nil)
	ips := make([]string, len(bs))
	for i, b := range bs {
		ips[i] = b.IP
	}
	d.waitUp(10*time.Second, true, ips...)
	time.Sleep(2 * time.Second)
	if logs := d.logs.String(); strings.Contains(logs, `"up":false`) {
		i := strings.Index(logs, `"up":false`)
		t.Fatalf("a healthy backend was marked down during the prober's own fd exhaustion: %s", logs[max(0, i-400):min(len(logs), i+200)])
	}
	l.halt(t, "DNS under fd exhaustion")
	t.Logf("local errors: %v", d.metric(`gslb_health_checks_total{result="local_error"}`))
	d.stop(5 * time.Second)
}
