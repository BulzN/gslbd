package e2e

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const rrlConfig = "rate_limit: {responses_per_second: 20, window: 2s, slip: 2}\n"

var httpClient = &http.Client{Timeout: 3 * time.Second}

// clientFrom returns a DNS client whose queries come from ip (127/8 is all
// local on Linux, so each 127.x.y.0/24 is a different client network).
func clientFrom(ip, network string, timeout time.Duration) *dns.Client {
	var laddr net.Addr = &net.UDPAddr{IP: net.ParseIP(ip)}
	if network == "tcp" {
		laddr = &net.TCPAddr{IP: net.ParseIP(ip)}
	}
	return &dns.Client{Net: network, Timeout: timeout, Dialer: &net.Dialer{LocalAddr: laddr, Timeout: timeout}}
}

// TestRateLimit: RRL limits identical responses to one client network
// (answers, truncated slips, silent drops) while another network, TCP from
// the same network and a client with a valid cookie are unaffected.
func TestRateLimit(t *testing.T) {
	d := startDaemon(t, zone+rrlConfig+"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n")
	// A burst as real traffic arrives: many sockets, so many source ports,
	// which SO_REUSEPORT spreads over every worker.
	raw := pack(t, q("app.gslb.test", dns.TypeA))
	var ok, tc, sent atomic.Int64
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("127.0.10.%d", i+1))}, mustUDPAddr(d.DNS))
			if err != nil {
				return
			}
			defer c.Close()
			for range 20 {
				if _, err := c.Write(raw); err == nil {
					sent.Add(1)
				}
			}
			buf := make([]byte, 1500)
			for {
				_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				var r dns.Msg
				if r.Unpack(buf[:n]) == nil {
					if r.Truncated {
						tc.Add(1)
					} else {
						ok.Add(1)
					}
				}
			}
		}()
	}
	wg.Wait()
	dropped := sent.Load() - ok.Load() - tc.Load()
	t.Logf("burst of %d identical queries from one /24: %d answered, %d truncated (slip), %d dropped", sent.Load(), ok.Load(), tc.Load(), dropped)
	// 20/s with one second of burst credit: about 20 full answers.
	if ok.Load() > 60 || tc.Load() == 0 || dropped == 0 {
		t.Fatalf("RRL at 20/s did not limit the burst: ok=%d tc=%d dropped=%d", ok.Load(), tc.Load(), dropped)
	}
	other := clientFrom("127.0.11.1", "udp", time.Second)
	for range 15 { // 10/s, half the limit
		if r, _, err := other.Exchange(q("app.gslb.test", dns.TypeA), d.DNS); err != nil || r.Truncated || len(r.Answer) != 1 {
			t.Fatalf("another client network was limited: %v %v", err, r)
		}
		time.Sleep(100 * time.Millisecond)
	}
	tcp := clientFrom("127.0.10.1", "tcp", time.Second)
	for range 20 {
		if r, _, err := tcp.Exchange(q("app.gslb.test", dns.TypeA), d.DNS); err != nil || len(r.Answer) != 1 {
			t.Fatalf("TCP from the limited network failed: %v %v", err, r)
		}
	}
	// The truncated slip sends a real client to TCP, and a valid cookie
	// exempts it from then on.
	m := ednsQ("app.gslb.test", dns.TypeA)
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0123456789abcdef"})
	r, _, err := tcp.Exchange(m, d.DNS)
	if err != nil || len(cookie(r)) != 48 {
		t.Fatalf("cookie over TCP: %v %v", err, r)
	}
	udp := clientFrom("127.0.10.1", "udp", time.Second)
	for range 50 {
		m := ednsQ("app.gslb.test", dns.TypeA)
		m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: cookie(r)})
		if a, _, err := udp.Exchange(m, d.DNS); err != nil || a.Truncated || len(a.Answer) != 1 {
			t.Fatalf("query with a valid cookie was limited: %v %v", err, a)
		}
	}
	if v := d.metric(`gslb_dns_ratelimited_total{action="drop"}`); v == 0 {
		t.Fatal("no drops counted")
	}
	d.stop(5 * time.Second)
}

// TestChaosReflectionAttack: an attacker floods queries spoofed as one
// victim network to make gslbd send traffic at it. RRL must hold the bytes
// sent to the victim well below the bytes the attacker sent (no
// amplification), while a legitimate network sees zero failures.
func TestChaosReflectionAttack(t *testing.T) {
	d := startDaemon(t, zone+rrlConfig+"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}, {addr: 192.0.2.2}]}]\n")
	stop := make(chan struct{})
	var sent, received atomic.Int64
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("127.0.20.%d", i+1))}, mustUDPAddr(d.DNS))
			if err != nil {
				return
			}
			defer c.Close()
			go func() { // the victim's inbox
				buf := make([]byte, 1500)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					received.Add(int64(n))
				}
			}()
			m := ednsQ("app.gslb.test", dns.TypeANY) // the classic amplification query
			raw := pack(t, m)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := c.Write(raw); err == nil {
					sent.Add(int64(len(raw)))
				}
				// Paced to stay within capacity: this test checks what RRL
				// promises (no amplification at the victim). A flood beyond
				// capacity is overload, covered by TestChaosGarbageAndOverload;
				// RRL limits responses, it does not add CPU.
				time.Sleep(50 * time.Microsecond)
			}
		}()
	}
	legit := startLoadFrom(d.DNS, "127.0.21.1", 4)
	time.Sleep(3 * time.Second)
	close(stop)
	wg.Wait()
	legit.halt(t, "legitimate network during the reflection attack")
	time.Sleep(200 * time.Millisecond)
	amp := float64(received.Load()) / float64(max(sent.Load(), 1))
	t.Logf("attacker sent %d bytes as the victim; the victim received %d (factor %.3f)", sent.Load(), received.Load(), amp)
	// With slip 2 every second limited response goes out as a bare
	// truncated reply about the size of the query, the rest are dropped:
	// the victim receives about 1/slip of what the attacker sent. Anything
	// near or above 1 would be amplification.
	if amp > 0.55 {
		t.Fatalf("reflection factor %.3f, want about 1/slip = 0.5 and never amplification", amp)
	}
	d.stop(5 * time.Second)
}

// TestChaosRandomSubdomainFlood ("water torture"): random names under the
// zone from one network are all NXDOMAIN with the same imputed name (the
// zone), so RRL limits them as one key; other networks are unaffected.
func TestChaosRandomSubdomainFlood(t *testing.T) {
	d := startDaemon(t, zone+rrlConfig+"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n")
	c := clientFrom("127.0.30.1", "udp", 50*time.Millisecond)
	answered := 0
	for range 400 {
		name := fmt.Sprintf("%x.gslb.test", rand.Uint64())
		if r, _, err := c.Exchange(q(name, dns.TypeA), d.DNS); err == nil && !r.Truncated && r.Rcode == dns.RcodeNameError {
			answered++
		}
	}
	t.Logf("400 random-subdomain queries: %d full NXDOMAIN answers", answered)
	if answered > 80 {
		t.Fatalf("random subdomains were not limited as one key: %d answered", answered)
	}
	legit := startLoadFrom(d.DNS, "127.0.31.1", 4)
	time.Sleep(time.Second)
	legit.halt(t, "another network after the flood")
	d.stop(5 * time.Second)
}

// startLoadFrom is startLoad with queries from a given source address, at a
// rate an RRL-limited server answers: distinct names, so each query has
// its own key.
func startLoadFrom(addr, src string, workers int) *load {
	l := &load{stop: make(chan struct{}), start: time.Now(), min: 10}
	for w := range workers {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			c := clientFrom(src, "udp", time.Second)
			for i := 0; ; i++ {
				select {
				case <-l.stop:
					return
				default:
				}
				r, _, err := c.Exchange(q("app.gslb.test", dns.TypeA), addr)
				if err == nil && (r.Truncated || len(r.Answer) != 1) {
					err = fmt.Errorf("bad answer: %v", r)
				}
				if err != nil {
					l.failed.Add(1)
					l.mu.Lock()
					if l.first == "" {
						l.first = err.Error()
					}
					l.mu.Unlock()
				} else {
					l.ok.Add(1)
				}
				time.Sleep(time.Duration(300+w) * time.Millisecond) // ~13/s per network, below the 20/s limit
			}
		}()
	}
	return l
}

func mustUDPAddr(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		panic(err)
	}
	return a
}

// TestChaosFreezeThaw: SIGSTOP freezes gslbd for 2.5 s (a VM pause, a GC
// storm, a noisy neighbour), then SIGCONT. Health probes that were in
// flight time out only because the prober was frozen: no backend may be
// marked down. Queries that waited in the socket buffer past shed_after are
// shed instead of answered late, and fresh queries are answered at once.
func TestChaosFreezeThaw(t *testing.T) {
	var bs []*backend
	var ys []string
	for i := range 4 {
		b := newBackend(t, fmt.Sprintf("127.0.40.%d", i+1))
		bs = append(bs, b)
		ys = append(ys, b.yaml(""))
	}
	d := startDaemon(t, zone+"dns: {shed_after: 500ms}\n"+
		"checks: {web: {type: http, path: /h, interval: 100ms, timeout: 80ms, rise: 1, fall: 1}}\n"+
		"domains:\n  - name: app.gslb.test\n    check: web\n    backends: ["+strings.Join(ys, ", ")+"]\n")
	ips := make([]string, len(bs))
	for i, b := range bs {
		ips[i] = b.IP
	}
	d.waitUp(5*time.Second, true, ips...)

	// Queries keep arriving while gslbd is frozen.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, _ := net.Dial("udp", d.DNS)
		defer c.Close()
		raw := pack(t, q("app.gslb.test", dns.TypeA))
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
				_, _ = c.Write(raw)
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	_ = d.cmd.Process.Signal(syscall.SIGSTOP)
	stopped := time.Now()
	time.Sleep(2500 * time.Millisecond)
	_ = d.cmd.Process.Signal(syscall.SIGCONT)
	resumed := time.Now()
	close(stop)
	wg.Wait()

	// Every query sent during the freeze came from one source port, so
	// SO_REUSEPORT put them all in one socket, and its buffer filled. Until
	// that socket's worker starts reading, the kernel drops any fresh query
	// that hashes to it. On the CI runner that window was the first 2 ms
	// after SIGCONT, and 16 of 40 runs lost a query sent in it. So wait
	// until gslbd answers and the stale counter stops moving. After that,
	// every fresh query must be answered.
	c := &dns.Client{Net: "udp", Timeout: time.Second}
	var first *dns.Msg
	var err error
	for time.Since(resumed) < 15*time.Second {
		first, _, err = c.Exchange(q("app.gslb.test", dns.TypeA), d.DNS)
		if err == nil && first != nil && len(first.Answer) == 1 {
			break
		}
	}
	if err != nil || first == nil || len(first.Answer) != 1 {
		t.Fatalf("after thaw: %v %v", err, first)
	}
	ready := time.Since(resumed)
	staleSeries := `gslb_dns_dropped_total{reason="stale"}`
	for prev := -1.0; time.Since(resumed) < 15*time.Second; time.Sleep(20 * time.Millisecond) {
		v := d.metric(staleSeries)
		if v > 0 && v == prev {
			break
		}
		prev = v
	}
	drained := time.Since(resumed)
	var worst time.Duration
	for i := range 49 {
		r, rtt, err := c.Exchange(q("app.gslb.test", dns.TypeA), d.DNS)
		if err != nil || len(r.Answer) != 1 {
			t.Fatalf("after thaw, fresh query %d of 49, backlog drained %v after SIGCONT: %v %v", i+1, drained, err, r)
		}
		worst = max(worst, rtt)
	}
	t.Logf("thawed: first answer %v and backlog drained %v after SIGCONT; then 49 fresh queries, worst %v", ready, drained, worst)
	time.Sleep(time.Second)
	if strings.Contains(d.logs.String(), `"up":false`) {
		t.Fatalf("a backend was marked down because the prober was frozen (SIGSTOP at %d, SIGCONT at %d, Unix ns)", stopped.UnixNano(), resumed.UnixNano())
	}
	d.waitUp(time.Second, true, ips...)
	if v := d.metric(`gslb_dns_dropped_total{reason="stale"}`); v == 0 {
		t.Fatal("queries that waited through the freeze were not shed")
	}
	t.Logf("shed %v stale queries; %v probes classified as prober stalls", d.metric(`gslb_dns_dropped_total{reason="stale"}`), d.metric(`gslb_health_checks_total{result="local_error"}`))
	d.stop(5 * time.Second)
}

// TestShutdownDrain: with lifecycle.shutdown_delay, SIGTERM fails /readyz
// at once but DNS keeps answering for the delay, so load balancers and
// Kubernetes endpoints drain before the sockets close.
func TestShutdownDrain(t *testing.T) {
	d := startDaemon(t, zone+"lifecycle: {shutdown_delay: 1s}\ndomains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n")
	d.signal(syscall.SIGTERM)
	time.Sleep(100 * time.Millisecond)
	if code := httpStatus(t, "http://"+d.Admin+"/readyz"); code != 503 {
		t.Fatalf("/readyz during drain: %d, want 503", code)
	}
	l := startLoad(d.DNS, "app.gslb.test", 4, map[string]bool{"192.0.2.1": true})
	time.Sleep(600 * time.Millisecond)
	l.halt(t, "queries during the drain delay")
	select {
	case <-d.done:
	case <-time.After(5 * time.Second):
		t.Fatal("did not exit after the drain delay")
	}
	if d.waitErr != nil {
		t.Fatalf("exit: %v", d.waitErr)
	}
}

// TestSignalsFromTheFirstAnswer: a server that answers also shuts down in order.
// SIGHUP and SIGTERM arrive with the first answer, before the start is complete.
// Neither may end the process the way they do by default.
func TestSignalsFromTheFirstAnswer(t *testing.T) {
	for range 5 {
		addr := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
		path := filepath.Join(t.TempDir(), "gslb.yaml")
		cfg := listenSection(addr, fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))) + zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(gslbdBin, "-config", path)
		var logs bytes.Buffer
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		query, buf := pack(t, q("app.gslb.test", dns.TypeA)), make([]byte, 1500)
		for deadline := time.Now().Add(15 * time.Second); ; {
			_, _ = c.Write(query)
			_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
			if _, err := c.Read(buf); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Signal(syscall.SIGQUIT) // prints all stacks, if it still runs
				t.Fatalf("no answer, then %v:\n%s", cmd.Wait(), logs.String())
			}
		}
		_ = c.Close()
		_ = cmd.Process.Signal(syscall.SIGHUP)
		time.Sleep(100 * time.Millisecond) // the channel holds one signal
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("exit: %v", err)
		}
	}
}

// TestConfigWatchSymlink: Kubernetes updates a mounted ConfigMap by swapping
// a "..data" symlink, and sends no signal. With lifecycle.watch_interval
// gslbd notices and reloads; a broken update is rejected once, not retried
// in a loop, and the running configuration keeps serving.
func TestConfigWatchSymlink(t *testing.T) {
	dir := t.TempDir()
	version := func(name, body string) {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, name, "gslb.yaml"), body)
		tmp := filepath.Join(dir, "..data_tmp")
		_ = os.Remove(tmp)
		if err := os.Symlink(name, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil { // atomic swap, as kubelet does
			t.Fatal(err)
		}
	}
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	admin := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	head := listenSection(dnsAddr, admin) + zone + "lifecycle: {watch_interval: 200ms}\n"
	version("v1", head+"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n")
	if err := os.Symlink("..data/gslb.yaml", filepath.Join(dir, "gslb.yaml")); err != nil {
		t.Fatal(err)
	}
	d := startDaemonAt(t, "", dnsAddr, admin, func(c *exec.Cmd) {
		c.Args = []string{gslbdBin, "-config", filepath.Join(dir, "gslb.yaml")}
	})
	version("v2", head+"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.2}]}]\n")
	eventually(t, 3*time.Second, "watched config applied", func() error {
		if a := addrs(d.query("udp", q("app.gslb.test", dns.TypeA))); len(a) != 1 || a[0] != "192.0.2.2" {
			return fmt.Errorf("%v", a)
		}
		return nil
	})
	version("v3", head+"domains: [{name: app.gslb.test, backends: [{addr: not-an-ip}]}]\n")
	time.Sleep(time.Second) // five watch ticks
	if n := strings.Count(d.logs.String(), "reload rejected"); n != 1 {
		t.Fatalf("a broken update should be rejected exactly once, got %d", n)
	}
	if a := addrs(d.query("udp", q("app.gslb.test", dns.TypeA))); len(a) != 1 || a[0] != "192.0.2.2" {
		t.Fatalf("running config lost after a broken update: %v", a)
	}
	d.stop(5 * time.Second)
}

func httpStatus(t *testing.T, url string) int {
	t.Helper()
	resp, err := httpClient.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestRefusedReply: a query from UDP port 0 has an answer that cannot be sent,
// because nothing can be sent to that port, and anyone can send one. It must
// not take the answers of the clients next to it with it. gslbd is stopped
// while they arrive, and has one worker, so that it finds them in one batch.
func TestRefusedReply(t *testing.T) {
	d := startDaemonWith(t, zone+"domains:\n  - {name: app.gslb.test, backends: [{addr: 192.0.2.1}]}\n",
		func(c *exec.Cmd) { c.Env = append(c.Env, "GOMAXPROCS=1") })
	raw, err := net.Dial("ip4:udp", "127.0.0.1")
	if err != nil {
		t.Skip("raw sockets need root:", err)
	}
	defer raw.Close()
	c, err := net.Dial("udp", d.DNS)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.(*net.UDPConn).SetReadBuffer(1 << 20) // the default one holds 199 answers
	query := pack(t, q("app.gslb.test", dns.TypeA))
	_, port, _ := net.SplitHostPort(d.DNS)
	dst, _ := strconv.Atoi(port)
	fromZero := binary.BigEndian.AppendUint16(make([]byte, 2), uint16(dst))
	fromZero = append(binary.BigEndian.AppendUint16(fromZero, uint16(8+len(query))), 0, 0) // no checksum
	fromZero = append(fromZero, query...)

	_ = d.cmd.Process.Signal(syscall.SIGSTOP)
	const n, zeros = 200, 25
	for i := range n {
		if i%(n/zeros) == 0 {
			if _, err := raw.Write(fromZero); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.Write(query); err != nil {
			t.Fatal(err)
		}
	}
	_ = d.cmd.Process.Signal(syscall.SIGCONT)
	got := 0
	for buf := make([]byte, 1500); got < n; got++ {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(buf); err != nil {
			break
		}
	}
	if dropped := d.metric(`gslb_dns_dropped_total{reason="malformed"}`); got != n || dropped != zeros {
		t.Fatalf("%d of %d queries answered, %v of %d counted as dropped", got, n, dropped, zeros)
	}
}
