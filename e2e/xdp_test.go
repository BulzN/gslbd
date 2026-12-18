package e2e

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/miekg/dns"

	"github.com/BulzN/gslbd/internal/xdpfilter"
)

// cpuSeconds is the user+system CPU time of a process, from /proc.
func cpuSeconds(t *testing.T, pid int) float64 {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+2:]))
	ut, _ := strconv.ParseFloat(f[11], 64)
	st, _ := strconv.ParseFloat(f[12], 64)
	return (ut + st) / 100 // USER_HZ
}

// flood sends identical queries from one /24 (src is a format for the
// last octet) with n senders, as fast as the sockets go.
func flood(addr, src string, n int, d time.Duration) int64 {
	var sent atomic.Int64
	var wg sync.WaitGroup
	stop := time.Now().Add(d)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf(src, i+10))}, mustUDPAddr(addr))
			if err != nil {
				return
			}
			defer c.Close()
			raw, _ := q("app.gslb.test", dns.TypeA).Pack()
			for time.Now().Before(stop) {
				if _, err := c.Write(raw); err == nil {
					sent.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	return sent.Load()
}

// xdpEnv is where gslbd runs and where the traffic comes from.
type xdpEnv struct {
	start   func(t *testing.T, cfg string) *daemon
	xdp     string // the xdp config block
	flood   string // flood sources: one /24
	senders int
	legit   string // legitimate source: another /24
	check   func(t *testing.T)
	lost    func() uint64 // packets dropped before XDP ran
	// spoofed flood: forged source addresses (4 bytes written by spoof),
	// and where a cookie-capable legitimate client sends from.
	spoof     func(r *rand.Rand, src []byte)
	cookieSrc string
}

// sh runs a command and fails the test on error.
func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// vethEnv puts gslbd in a network namespace behind a veth pair. Traffic from
// this namespace crosses the veth, so the program runs in the veth driver's
// receive path: native (driver) mode, the mode production NICs use.
//
// One flood sender: a veth receive queue copies every packet (no XDP
// headroom) and runs ~2.7 Mpps on one core. Four senders overflow its
// 256-entry ring and packets die before XDP sees them, legitimate ones too.
// The hardware equivalent is an RX ring overflow: XDP capacity is
// queues x per-core rate, and a flood beyond it needs more queues or
// filtering upstream. One sender costs more per packet than the receiver,
// so it can't overflow the queue on any CPU.
func vethEnv(t *testing.T) xdpEnv {
	ns, ipBin := newVeth(t)
	sh(t, "ip", "addr", "add", "10.99.0.2/24", "dev", "gx0")
	for _, a := range []string{"10.99.0.10", "10.99.0.11", "10.99.0.12", "10.99.0.13", "10.98.0.2", "10.98.0.3"} {
		sh(t, "ip", "addr", "add", a+"/32", "dev", "gx0")
	}
	sh(t, "ip", "-n", ns, "addr", "add", "10.99.0.1/24", "dev", "gx1")
	sh(t, "ip", "-n", ns, "route", "add", "10.98.0.0/24", "dev", "gx1")
	// Replies to forged sources leave through a gateway, as on a real
	// network: one neighbour entry, not one per forged address.
	sh(t, "ip", "-n", ns, "route", "add", "default", "via", "10.99.0.2", "dev", "gx1")
	return xdpEnv{
		start:   inNS(ns, ipBin, "10.99.0.1:5353", "10.99.0.1:8080"),
		xdp:     "xdp: {interface: gx1, mode: native, queries_per_second: 200}\n",
		flood:   "10.99.0.%d",
		senders: 1,
		legit:   "10.98.0.2",
		spoof: func(r *rand.Rand, src []byte) { // 100.64.0.0/10, a forged network per packet
			v := r.Uint32()
			src[0], src[1], src[2], src[3] = 100, 64|byte(v>>24)&63, byte(v>>16), byte(v)
		},
		cookieSrc: "10.98.0.3",
		lost:      vethLost,
		check:     driverMode(ns),
	}
}

// vethEnv6 is vethEnv over IPv6 only, for traffic that exercises the
// program's IPv6 parsing, prefix masks and cookie addresses. There is no
// spoofed-source variant: forging IPv6 sources needs a raw IPv6 socket.
func vethEnv6(t *testing.T) xdpEnv {
	ns, ipBin := newVeth(t)
	// nodad: without it an address stays tentative for about a second after
	// it is added, and binding to it fails.
	sh(t, "ip", "-6", "addr", "add", "fd99::2/64", "dev", "gx0", "nodad")
	for _, a := range []string{"fd99::10", "fd99::11", "fd99::12", "fd99::13", "fd98::2", "fd98::3"} {
		sh(t, "ip", "-6", "addr", "add", a+"/128", "dev", "gx0", "nodad")
	}
	sh(t, "ip", "-n", ns, "-6", "addr", "add", "fd99::1/64", "dev", "gx1", "nodad")
	sh(t, "ip", "-n", ns, "-6", "route", "add", "fd98::/64", "dev", "gx1")
	return xdpEnv{
		start:     inNS(ns, ipBin, "[fd99::1]:5353", "[fd99::1]:8080"),
		xdp:       "xdp: {interface: gx1, mode: native, queries_per_second: 200}\n",
		flood:     "fd99::%d", // fd99::10 to ::13: one /56 and one /64
		senders:   1,
		legit:     "fd98::2",
		cookieSrc: "fd98::3",
		lost:      vethLost,
		check:     driverMode(ns),
	}
}

// newVeth creates the veth pair gx0 (this namespace) and gx1 (in a new
// namespace, where gslbd runs), both up.
func newVeth(t *testing.T) (ns, ipBin string) {
	t.Helper()
	ns = "gslb-xdp"
	// Namespace teardown is asynchronous: delete the veth pair explicitly,
	// before and after, so the next test can create it at once.
	cleanup := func() {
		_ = exec.Command("ip", "link", "del", "gx0").Run()
		_ = exec.Command("ip", "netns", "del", ns).Run()
	}
	cleanup()
	sh(t, "ip", "netns", "add", ns)
	t.Cleanup(cleanup)
	sh(t, "ip", "link", "add", "gx0", "type", "veth", "peer", "name", "gx1", "netns", ns)
	sh(t, "ip", "link", "set", "gx0", "up")
	sh(t, "ip", "-n", ns, "link", "set", "gx1", "up")
	sh(t, "ip", "-n", ns, "link", "set", "lo", "up")
	ipBin, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	return ns, ipBin
}

// inNS starts gslbd inside the namespace. `ip netns exec` execs the daemon
// in place, so the process id is the daemon's.
func inNS(ns, ipBin, dnsAddr, adminAddr string) func(*testing.T, string) *daemon {
	return func(t *testing.T, cfg string) *daemon {
		return startDaemonAt(t, cfg, dnsAddr, adminAddr, func(c *exec.Cmd) {
			c.Path = ipBin
			c.Args = append([]string{"ip", "netns", "exec", ns}, c.Args...)
		})
	}
}

// vethLost counts packets the veth dropped before the program ran.
func vethLost() uint64 {
	raw, _ := os.ReadFile("/sys/class/net/gx0/statistics/tx_dropped")
	n, _ := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	return n
}

// driverMode fails the test unless the program is attached in driver mode,
// so a silent fallback to generic mode cannot pass for a native run.
func driverMode(ns string) func(*testing.T) {
	return func(t *testing.T) {
		if out := sh(t, "ip", "-n", ns, "link", "show", "gx1"); !strings.Contains(out, "xdp ") || strings.Contains(out, "xdpgeneric") {
			t.Fatalf("not attached in driver mode:\n%s", out)
		}
	}
}

// TestXDPFloodFilter runs the same single-network flood against gslbd
// without and with the XDP pre-filter, in generic mode (loopback) and in
// native mode (veth driver). With the filter, the flood's packets die before
// the socket layer: gslbd's own CPU drops to a fraction, and a legitimate
// network sees zero failures. Needs CAP_BPF, CAP_NET_ADMIN and CAP_SYS_ADMIN
// for the namespace (make chaos).
func TestXDPFloodFilter(t *testing.T) {
	requireXDP(t)
	t.Run("generic", func(t *testing.T) { floodTest(t, loEnv()) })
	t.Run("native", func(t *testing.T) { floodTest(t, vethEnv(t)) })
}

// loEnv runs gslbd on loopback with the filter in generic mode.
func loEnv() xdpEnv {
	return xdpEnv{
		start:   startDaemon,
		xdp:     "xdp: {interface: lo, mode: generic, queries_per_second: 200}\n",
		flood:   "127.0.60.%d",
		senders: 4,
		legit:   "127.0.61.1",
		lost:    func() uint64 { return 0 },
		spoof: func(r *rand.Rand, src []byte) { // 127.128.0.0/9: 32768 forged /24s, away from the clients
			v := r.Uint32()
			src[0], src[1], src[2], src[3] = 127, 128|byte(v>>24), byte(v>>16), byte(v)
		},
		cookieSrc: "127.0.62.1",
	}
}

func requireXDP(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("XDP is Linux only")
	}
	f, err := xdpfilter.Load(xdpfilter.Config{QueriesPerSecond: 1, Burst: time.Second, V4Bits: 24, V6Bits: 56, Ports: []uint16{53}})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.Is(err, os.ErrPermission) && !errors.As(err, &ve) {
			t.Skipf("no CAP_BPF (run: make chaos): %v", err)
		}
		t.Fatalf("%+v", err)
	}
	_ = f.Close()
}

// spoofFlood sends DNS queries through a raw socket, each from a forged
// source address and port (IP_HDRINCL; needs CAP_NET_RAW), as fast as the
// socket goes. Replies go to the forged addresses, as in a real attack.
func spoofFlood(t *testing.T, addr string, spoof func(*rand.Rand, []byte), senders int, d time.Duration) int64 {
	t.Helper()
	dst := mustUDPAddr(addr)
	raw, _ := q("app.gslb.test", dns.TypeA).Pack()
	var sent atomic.Int64
	var wg sync.WaitGroup
	stop := time.Now().Add(d)
	for i := range senders {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
		if err != nil {
			t.Skipf("raw socket (needs CAP_NET_RAW): %v", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer syscall.Close(fd)
			pkt := make([]byte, 28+len(raw))
			pkt[0], pkt[8], pkt[9] = 0x45, 64, syscall.IPPROTO_UDP // kernel fills length, id, checksum
			copy(pkt[16:20], dst.IP.To4())
			binary.BigEndian.PutUint16(pkt[22:], uint16(dst.Port))
			binary.BigEndian.PutUint16(pkt[24:], uint16(8+len(raw)))
			copy(pkt[28:], raw)
			sa := &syscall.SockaddrInet4{}
			copy(sa.Addr[:], dst.IP.To4())
			r := rand.New(rand.NewPCG(uint64(i), 1))
			for time.Now().Before(stop) {
				spoof(r, pkt[12:16])
				binary.BigEndian.PutUint16(pkt[20:], uint16(1024+r.IntN(60000)))
				if syscall.Sendto(fd, pkt, 0, sa) == nil {
					sent.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	return sent.Load()
}

// cookieClient queries like a resolver that implements DNS cookies: it
// learns a server cookie and sends it back on every later query.
type cookieClient struct {
	c                *dns.Client
	cookie           string // client cookie, then client + server cookie
	ok, failed, prov atomic.Int64
	first            string
	stop             chan struct{}
	wg               sync.WaitGroup
}

func newCookieClient(src string) *cookieClient {
	return &cookieClient{c: clientFrom(src, "udp", time.Second), cookie: "c0ffee00c0ffee00", stop: make(chan struct{})}
}

func (cc *cookieClient) query(addr string) error {
	m := ednsQ("app.gslb.test", dns.TypeA)
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: cc.cookie})
	r, _, err := cc.c.Exchange(m, addr)
	if err == nil && len(r.Answer) != 1 {
		err = fmt.Errorf("bad answer: %v", r)
	}
	if err != nil {
		return err
	}
	if c := cookie(r); len(c) == 48 {
		cc.cookie = c
	}
	return nil
}

// run queries every 75 ms until stopped (one goroutine: one cookie).
func (cc *cookieClient) run(addr string) {
	cc.wg.Add(1)
	go func() {
		defer cc.wg.Done()
		for {
			select {
			case <-cc.stop:
				return
			default:
			}
			if len(cc.cookie) == 48 {
				cc.prov.Add(1)
			}
			if err := cc.query(addr); err != nil {
				cc.failed.Add(1)
				if cc.first == "" {
					cc.first = err.Error()
				}
			} else {
				cc.ok.Add(1)
			}
			time.Sleep(75 * time.Millisecond)
		}
	}()
}

func (cc *cookieClient) halt() { close(cc.stop); cc.wg.Wait() }

// TestXDPSpoofedFlood: a flood from forged random sources, one network per
// packet, defeats a per-network budget: every network stays under it. The
// cookie check holds every query without a valid server cookie to a small
// budget instead, so the flood dies in the kernel while a resolver that
// implements DNS cookies (RFC 7873) sees no failures. A resolver without
// cookies competes with the flood for that budget: the cost of the policy,
// reported, not hidden.
func TestXDPSpoofedFlood(t *testing.T) {
	requireXDP(t)
	t.Run("generic", func(t *testing.T) { spoofTest(t, loEnv()) })
	t.Run("native", func(t *testing.T) { spoofTest(t, vethEnv(t)) })
}

func spoofTest(t *testing.T, env xdpEnv) {
	base := zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
	run := func(xdp string) (cpu float64, sent int64, d *daemon, cc *cookieClient, plain *load) {
		d = env.start(t, base+xdp)
		cc = newCookieClient(env.cookieSrc)
		if err := cc.query(d.DNS); err != nil || len(cc.cookie) != 48 {
			t.Fatalf("cookie bootstrap before the flood: %v %q", err, cc.cookie)
		}
		cc.run(d.DNS)
		plain = startLoadFrom(d.DNS, env.legit, 2)
		pid := d.cmd.Process.Pid
		before := cpuSeconds(t, pid)
		sent = spoofFlood(t, d.DNS, env.spoof, env.senders, 3*time.Second)
		cpu = cpuSeconds(t, pid) - before
		cc.halt()
		close(plain.stop)
		plain.wg.Wait()
		return cpu, sent, d, cc, plain
	}
	perNet := strings.TrimSuffix(env.xdp, "}\n")
	cpuOff, sentOff, off, ccOff, plainOff := run(perNet + "}\n")
	passedOff := off.metric(`gslb_xdp_packets_total{action="pass"}`)
	off.stop(5 * time.Second)
	cpuOn, sentOn, on, ccOn, plainOn := run(perNet + ", unverified_queries_per_second_per_cpu: 1000}\n")
	dropped := on.metric(`gslb_xdp_packets_total{action="drop_unverified"}`)
	proven := on.metric(`gslb_xdp_packets_total{action="pass_cookie"}`)
	on.stop(5 * time.Second)

	t.Logf("per-network budget only: %d forged packets in 3 s, %.0f passed the filter, gslbd used %.2f CPU-s; cookie resolver %d ok, %d failed; resolver without cookies %d ok, %d failed",
		sentOff, passedOff, cpuOff, ccOff.ok.Load(), ccOff.failed.Load(), plainOff.ok.Load(), plainOff.failed.Load())
	t.Logf("with the cookie check:   %d forged packets in 3 s, %.0f dropped as unproven, gslbd used %.2f CPU-s; cookie resolver %d ok, %d failed (%.0f queries passed as proven); resolver without cookies %d ok, %d failed",
		sentOn, dropped, cpuOn, ccOn.ok.Load(), ccOn.failed.Load(), proven, plainOn.ok.Load(), plainOn.failed.Load())
	if ccOn.failed.Load() != 0 {
		t.Fatalf("the cookie resolver failed %d times under the flood; first: %s", ccOn.failed.Load(), ccOn.first)
	}
	if proven < float64(ccOn.prov.Load()) {
		t.Fatalf("%.0f queries passed as proven, the client sent %d with a server cookie", proven, ccOn.prov.Load())
	}
	if dropped < float64(sentOn)/2 {
		t.Fatalf("the cookie check dropped %.0f of %d forged packets", dropped, sentOn)
	}
	if passedOff < float64(sentOff)/2 {
		t.Fatalf("baseline: the per-network budget alone stopped the forged flood (%.0f of %d passed): the test does not spoof", passedOff, sentOff)
	}
	if cpuOn > cpuOff/3 {
		t.Fatalf("gslbd CPU with the cookie check %.2f s vs %.2f s without: the forged flood still reaches userspace", cpuOn, cpuOff)
	}
}

func floodTest(t *testing.T, env xdpEnv) {
	base := zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
	run := func(cfg string) (cpu float64, sent int64, d *daemon, legit *load) {
		d = env.start(t, cfg)
		legit = startLoadFrom(d.DNS, env.legit, 4)
		pid := d.cmd.Process.Pid
		before := cpuSeconds(t, pid)
		sent = flood(d.DNS, env.flood, env.senders, 3*time.Second)
		cpu = cpuSeconds(t, pid) - before
		close(legit.stop)
		legit.wg.Wait()
		return cpu, sent, d, legit
	}

	cpuOff, sentOff, off, legitOff := run(base)
	off.stop(5 * time.Second)
	lost := env.lost()
	cpuOn, sentOn, on, legitOn := run(base + env.xdp)
	lost = env.lost() - lost
	if env.check != nil {
		env.check(t)
	}
	drops := on.metric(`gslb_xdp_packets_total{action="drop_rate"}`)
	passed := on.metric(`gslb_xdp_packets_total{action="pass"}`)
	on.stop(5 * time.Second)

	t.Logf("without XDP: %d flood packets in 3 s, gslbd used %.2f CPU-s; legitimate network %d ok, %d failed", sentOff, cpuOff, legitOff.ok.Load(), legitOff.failed.Load())
	t.Logf("with XDP:    %d flood packets in 3 s, gslbd used %.2f CPU-s; legitimate network %d ok, %d failed; filter dropped %.0f, passed %.0f; lost before XDP %d",
		sentOn, cpuOn, legitOn.ok.Load(), legitOn.failed.Load(), drops, passed, lost)
	if legitOn.failed.Load() != 0 {
		t.Fatalf("legitimate network failed %d times with the filter on (%d packets lost before XDP ran); first: %s", legitOn.failed.Load(), lost, legitOn.first)
	}
	if drops < float64(sentOn)/2 {
		t.Fatalf("the filter dropped %.0f of %d flood packets", drops, sentOn)
	}
	if cpuOn > cpuOff/3 {
		t.Fatalf("gslbd CPU with the filter %.2f s vs %.2f s without: the flood still reaches userspace", cpuOn, cpuOff)
	}
}
