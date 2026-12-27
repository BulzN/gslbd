// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// TestXDPBypass runs gslbd with xdp.bypass behind a veth pair. The kernel's own
// count of UDP datagrams tells which way a query went.
func TestXDPBypass(t *testing.T) {
	requireXDP(t)
	for _, queues := range []int{1, 4} {
		t.Run(fmt.Sprintf("queues=%d", queues), func(t *testing.T) { bypassTest(t, queues) })
	}
}

// bypassVeth makes a veth pair, gx1 having that many queues and a namespace of
// its own, and returns a count of the UDP datagrams that went through the network
// stack there.
func bypassVeth(t *testing.T, queues, sendQueues int) (ns, ipBin string, received func() int) {
	ns, ipBin = newVeth(t)
	sh(t, "ip", "link", "del", "gx0")
	n, m := strconv.Itoa(queues), strconv.Itoa(sendQueues)
	sh(t, "ip", "link", "add", "gx0", "numrxqueues", m, "numtxqueues", n, "type", "veth", "peer", "name", "gx1", "numrxqueues", n, "numtxqueues", m, "netns", ns)
	sh(t, "ip", "link", "set", "gx0", "up")
	sh(t, "ip", "-n", ns, "link", "set", "gx1", "up")
	sh(t, "ip", "addr", "add", "10.99.0.2/24", "dev", "gx0")
	sh(t, "ip", "-6", "addr", "add", "fd99::2/64", "dev", "gx0", "nodad")
	sh(t, "ip", "-n", ns, "addr", "add", "10.99.0.1/24", "dev", "gx1")
	sh(t, "ip", "-n", ns, "-6", "addr", "add", "fd99::1/64", "dev", "gx1", "nodad")
	return ns, ipBin, func() (n int) {
		for _, l := range strings.Split(sh(t, "ip", "netns", "exec", ns, "cat", "/proc/net/snmp", "/proc/net/snmp6"), "\n") {
			f := strings.Fields(l)
			if len(f) > 1 && (f[0] == "Udp:" || f[0] == "Udp6InDatagrams") {
				if v, err := strconv.Atoi(f[1]); err == nil {
					n += v
				}
			}
		}
		return n
	}
}

const oneDomain = "zones:\n  - {name: gslb.test, ns: [ns1.gslb.test], hostmaster: h.gslb.test}\n" +
	"domains:\n  - name: app.gslb.test\n    backends: [{addr: 192.0.2.1}]\n"

// TestXDPBypassSetups covers what the bypass must see at the start, because
// nothing fails there and queries are lost afterwards.
func TestXDPBypassSetups(t *testing.T) {
	requireXDP(t)
	load := func(t *testing.T, xdp string, rx, tx int) (viaKernel int) {
		ns, ipBin, received := bypassVeth(t, rx, tx)
		inNS(ns, ipBin, "[::]:5353", "10.99.0.1:8080")(t, xdp+oneDomain)
		before, stop := received(), make(chan struct{})
		ok, failed, first, wait := runLoad("10.99.0.1:5353", 32, stop)
		time.Sleep(500 * time.Millisecond)
		close(stop)
		wait()
		if failed.Load() > 0 || ok.Load() < 1000 {
			t.Errorf("%d answers, %d failures, first: %s", ok.Load(), failed.Load(), first())
		}
		return received() - before
	}
	// A receive queue without a send queue cannot answer, so the kernel gets it.
	t.Run("fewer send queues", func(t *testing.T) {
		if n := load(t, bypassXDP, 4, 2); n == 0 {
			t.Error("nothing went through the kernel's network stack")
		}
	})
	t.Run("generic", func(t *testing.T) {
		if n := load(t, strings.Replace(bypassXDP, "native", "generic", 1), 1, 1); n != 0 {
			t.Errorf("%d queries went through the kernel's network stack", n)
		}
	})
	for name, link := range map[string][]string{
		"a VLAN on top": {"link", "add", "link", "gx1", "name", "gx1.5", "type", "vlan", "id", "5"},
		"a bond":        {"link", "add", "bond5", "type", "bond"},
	} {
		t.Run(name, func(t *testing.T) {
			ns, ipBin, _ := bypassVeth(t, 1, 1)
			sh(t, append([]string{"ip", "-n", ns}, link...)...)
			cfg := t.TempDir() + "/gslb.yaml"
			xdp := bypassXDP
			if name == "a bond" {
				xdp = strings.Replace(xdp, "gx1", "bond5", 1)
			}
			writeFile(t, cfg, "listen: {dns: [\"127.0.0.1:5353\"], admin: \"127.0.0.1:8080\"}\n"+xdp+oneDomain)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, ipBin, "netns", "exec", ns, gslbdBin, "-config", cfg).CombinedOutput()
			if err == nil || ctx.Err() != nil || !strings.Contains(string(out), "bypass: ") {
				t.Errorf("gslbd started, or gave no reason: %v\n%s", err, out)
			}
		})
	}
}

// TestXDPBypassGone makes the bypass impossible while gslbd runs. The filter has
// to outlive it, or a failed upgrade would open the door to a flood.
func TestXDPBypassGone(t *testing.T) {
	requireXDP(t)
	ns, ipBin, received := bypassVeth(t, 1, 1)
	d := inNS(ns, ipBin, "[::]:5353", "10.99.0.1:8080")(t, bypassXDP+oneDomain)
	sh(t, "ip", "-n", ns, "link", "add", "link", "gx1", "name", "gx1.5", "type", "vlan", "id", "5")
	writeFile(t, d.cfgPath, "not a configuration")
	_ = syscall.Kill(d.status().PID, syscall.SIGUSR2)
	eventually(t, 30*time.Second, "the failed upgrade", func() error {
		if !strings.Contains(d.logs.String(), "re-attach after the failed upgrade") {
			return errors.New("not logged")
		}
		return nil
	})
	driverMode(ns)(t)
	before := received()
	if _, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(q("app.gslb.test", dns.TypeA), "10.99.0.1:5353"); err != nil || received() != before+1 {
		t.Errorf("%d queries went through the kernel's network stack: %v", received()-before, err)
	}
	if v := d.metric(`gslb_xdp_packets_total{action="pass"}`); v != 1 {
		t.Errorf("the filter has let %v queries through, want 1", v)
	}
}

const bypassXDP = "xdp: {interface: gx1, mode: native, queries_per_second: 1000000000, bypass: true}\n"

func bypassTest(t *testing.T, queues int) {
	ns, ipBin, received := bypassVeth(t, queues, queues)

	dir := t.TempDir()
	plain := dir + "/plain.yaml"
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("{addr: 192.0.2.%d}", i+1))
	}
	zones := func(sec string) string {
		return "zones:\n  - {name: gslb.test, ns: [ns1.gslb.test], hostmaster: h.gslb.test" + sec + "}\n" +
			"domains:\n  - name: app.gslb.test\n    backends: [{addr: 192.0.2.1}]\n" +
			"  - {name: many.gslb.test, affinity: client, max_answers: 4, backends: [" + strings.Join(many, ", ") + "]}\n"
	}
	writeFile(t, plain, "listen: {dns: [\"127.0.0.1:1\"], admin: \"127.0.0.1:1\"}\n"+zones(""))
	key := genKey(t, plain, dir, "gslb.test", "-ksk")
	cfg := bypassXDP + zones(fmt.Sprintf(", dnssec: {keys: [%q]}", key))
	d := inNS(ns, ipBin, "[::]:5353", "10.99.0.1:8080")(t, cfg)
	if logs := d.logs.String(); !strings.Contains(logs, "xdp bypass on") {
		t.Fatalf("the bypass is not on:\n%s", logs)
	}
	driverMode(ns)(t)

	four, six := "10.99.0.1:5353", "[fd99::1]:5353"
	ask := func(network, to string, m *dns.Msg) *dns.Msg {
		t.Helper()
		c := &dns.Client{Net: network, Timeout: 2 * time.Second, UDPSize: 1232}
		r, _, err := c.Exchange(m, to)
		if err != nil {
			t.Fatalf("%s %s %v: %v", network, to, m.Question, err)
		}
		return r
	}
	signed := func(name string, qtype uint16) *dns.Msg {
		m := q(name, qtype)
		m.SetEdns0(1232, true)
		return m
	}

	t.Run("answers", func(t *testing.T) {
		before := received()
		for _, to := range []string{four, six} {
			for _, m := range []*dns.Msg{q("app.gslb.test", dns.TypeA), q("gslb.test", dns.TypeSOA), signed("app.gslb.test", dns.TypeA), signed("gslb.test", dns.TypeDNSKEY), q("example.com", dns.TypeA)} {
				u, c := ask("udp", to, m), ask("tcp", to, m)
				if u.Rcode != c.Rcode || fmt.Sprint(u.Answer, u.Ns) != fmt.Sprint(c.Answer, c.Ns) {
					t.Errorf("%s over UDP:\n%v\nover TCP:\n%v", to, u, c)
				}
			}
		}
		if n := received() - before; n != 0 {
			t.Errorf("%d queries went through the kernel's network stack", n)
		}
	})

	t.Run("load", func(t *testing.T) {
		before := received()
		for _, to := range []string{four, six} {
			stop := make(chan struct{})
			ok, failed, first, wait := runLoad(to, 32, stop)
			time.Sleep(time.Second)
			close(stop)
			wait()
			t.Logf("%s: %d answers", to, ok.Load())
			if failed.Load() > 0 || ok.Load() < 1000 {
				t.Errorf("%s: %d answers, %d failures, first: %s", to, ok.Load(), failed.Load(), first())
			}
		}
		if n := received() - before; n != 0 {
			t.Errorf("%d queries went through the kernel's network stack", n)
		}
	})

	// Nearly every client network gets a set of addresses that was not signed
	// before, so these take the waiting list. 16 queries at once fit in it.
	t.Run("signatures", func(t *testing.T) {
		csk, before := keyOf(t, key), received()
		var wg sync.WaitGroup
		for w := range 16 {
			wg.Go(func() {
				c := &dns.Client{Timeout: 5 * time.Second, UDPSize: 1232}
				for i := range 50 {
					m := withECS(q("many.gslb.test", dns.TypeA), fmt.Sprintf("10.%d.%d.0/24", w, i))
					m.IsEdns0().SetDo()
					r, _, err := c.Exchange(m, four)
					if err != nil || len(r.Answer) != 5 {
						t.Errorf("%v: %v", err, r)
						return
					}
					if sig, ok := r.Answer[4].(*dns.RRSIG); !ok || sig.Verify(csk, r.Answer[:4]) != nil {
						t.Errorf("not signed: %v", r)
						return
					}
				}
			})
		}
		wg.Wait()
		if n := received() - before; n != 0 {
			t.Errorf("%d queries went through the kernel's network stack", n)
		}
	})

	// What the program leaves to the kernel is still answered.
	t.Run("the rest", func(t *testing.T) {
		before := received()
		c, err := (&net.Dialer{Control: func(_, _ string, rc syscall.RawConn) (err error) {
			_ = rc.Control(func(fd uintptr) {
				err = syscall.SetsockoptString(int(fd), syscall.IPPROTO_IP, syscall.IP_OPTIONS, "\x01\x01\x01\x00")
			})
			return err
		}}).DialContext(t.Context(), "udp", four)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		r, _, err := (&dns.Client{Timeout: 2 * time.Second}).ExchangeWithConn(q("app.gslb.test", dns.TypeA), &dns.Conn{Conn: c})
		if err != nil || len(r.Answer) != 1 {
			t.Errorf("with IP options: %v %v", r, err)
		}
		if n := received() - before; n != 1 {
			t.Errorf("%d queries went through the kernel's network stack, want 1", n)
		}
	})

	t.Run("metrics", func(t *testing.T) {
		for _, reason := range []string{"receive_ring", "send_buffer", "malformed", "signing"} {
			if v := d.metric(`gslb_dns_dropped_total{reason="` + reason + `"}`); v != 0 {
				t.Errorf("%s: %v", reason, v)
			}
		}
	})

	t.Run("upgrade", func(t *testing.T) { upgradeXDP(t, d, four, received) })
}

// TestXDPUpgrade upgrades gslbd with the filter alone.
func TestXDPUpgrade(t *testing.T) {
	requireXDP(t)
	ns, ipBin, _ := bypassVeth(t, 1, 1)
	d := inNS(ns, ipBin, "[::]:5353", "10.99.0.1:8080")(t, "xdp: {interface: gx1, mode: native, queries_per_second: 1000000000}\n"+
		oneDomain)
	upgradeXDP(t, d, "10.99.0.1:5353", nil)
}

// upgradeXDP upgrades d under load, twice without success and then for good. No
// query may fail, because the program is replaced and never leaves the interface.
// The kernel would throw away what is in the driver's ring if it did.
func upgradeXDP(t *testing.T, d *daemon, addr string, received func() int) {
	t.Helper()
	bypassed := func(who string) {
		t.Helper()
		if received == nil {
			return
		}
		before := received()
		if _, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(q("app.gslb.test", dns.TypeA), addr); err != nil {
			t.Error(err)
		}
		if n := received() - before; n != 0 {
			t.Errorf("%s does not use the bypass", who)
		}
	}
	back := "xdp pre-filter attached" // logged at each start
	if received != nil {
		back = "xdp bypass on"
	}
	stop := make(chan struct{})
	ok, failed, first, wait := runLoad(addr, 16, stop)
	time.Sleep(300 * time.Millisecond)

	// A new process that ends before it is ready. The old one goes on.
	good, err := os.ReadFile(d.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	old, lost := d.status().PID, int64(0)

	// New limits hold after a failed upgrade too. A new mode needs a restart, and
	// until then the program is known by the mode it has.
	writeFile(t, d.cfgPath, strings.NewReplacer("1000000000", "900000000", "mode: native", "mode: generic").Replace(string(good)))
	_ = syscall.Kill(old, syscall.SIGHUP)
	eventually(t, 10*time.Second, "the reload", func() error {
		if logs := d.logs.String(); !strings.Contains(logs, "configuration reloaded") || !strings.Contains(logs, "xdp.mode changed; restart to apply it") {
			return errors.New("not logged")
		}
		return nil
	})
	for i, bad := range []string{
		"not a configuration",
		strings.Replace(string(good), "interface: gx1", "interface: lo", 1), // takes the program off gx1, and lo has no native mode
	} {
		writeFile(t, d.cfgPath, bad)
		_ = syscall.Kill(old, syscall.SIGUSR2)
		eventually(t, 30*time.Second, "the failed upgrade", func() error {
			logs := d.logs.String()
			if n, m := strings.Count(logs, "upgrade failed; still serving"), strings.Count(logs, back); n != i+1 || m != i+2 {
				return fmt.Errorf("%d failures and %d times %q logged", n, m, back)
			}
			return nil
		})
		time.Sleep(100 * time.Millisecond)
		bypassed("the old process after a failed upgrade")
		if i == 0 && failed.Load() > 0 {
			t.Errorf("%d failures in a failed upgrade, first: %s", failed.Load(), first())
		}
		lost = failed.Load()
	}
	writeFile(t, d.cfgPath, string(good))
	if logs := d.logs.String(); strings.Count(logs, `"mode":"native","queries_per_second_per_network":9e+08`) != 2 {
		t.Errorf("a failed upgrade undid the reload:\n%s", logs)
	}
	if lost > 2*16 { // detached and attached, with one query of each client under way
		t.Errorf("%d failures while the program was off, first: %s", lost, first())
	}

	_ = syscall.Kill(old, syscall.SIGUSR2)
	select {
	case <-d.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the old process is still there")
	}
	next := d.status().PID
	t.Cleanup(func() { _ = syscall.Kill(next, syscall.SIGKILL) })
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wait()
	t.Logf("pid %d to %d, %d answers, %d failures while the program was off, %d in the upgrade", old, next, ok.Load(), lost, failed.Load()-lost)
	if failed.Load() > lost || next == old {
		t.Errorf("%d failures in the upgrade, first: %s", failed.Load()-lost, first())
	}
	bypassed("the new process")
	_ = syscall.Kill(next, syscall.SIGTERM)
	if ws := waitExit(t, next, 10*time.Second); ws.ExitStatus() != 0 {
		t.Errorf("exited with %v", ws)
	}
	if logs := d.logs.String(); strings.Contains(logs, "DATA RACE") || strings.Contains(logs, "re-attach after") {
		t.Error(logs)
	}
}

// TestXDPBypassQueueTaken starts gslbd while something else still has one of the
// queues, as after a restart: a kernel with lazy RCU callbacks frees a queue
// seconds after its socket was closed. The kernel's sockets answer until all
// queues are there.
func TestXDPBypassQueueTaken(t *testing.T) {
	requireXDP(t)
	ns, ipBin, received := bypassVeth(t, 4, 4)
	takeQueue(t, ns, 3, 2*time.Second)
	stop := make(chan struct{})
	type result struct {
		ok, failed int64
		first      string
	}
	done := make(chan result, 1)
	go func() {
		c := &dns.Client{Timeout: 100 * time.Millisecond}
		for up := false; !up; {
			select {
			case <-stop:
			default:
				r, _, err := c.Exchange(q("app.gslb.test", dns.TypeA), "10.99.0.1:5353")
				up = err == nil && r.Rcode == dns.RcodeSuccess
				continue
			}
			break
		}
		ok, failed, first, wait := runLoad("10.99.0.1:5353", 4, stop)
		wait()
		done <- result{ok.Load(), failed.Load(), first()}
	}()
	start := time.Now()
	d := inNS(ns, ipBin, "[::]:5353", "10.99.0.1:8080")(t, bypassXDP+
		oneDomain)
	took := time.Since(start)
	time.Sleep(300 * time.Millisecond)
	before := received()
	time.Sleep(100 * time.Millisecond)
	through := received() - before
	close(stop)
	r := <-done
	t.Logf("ready after %v, %d answers, %d failures", took.Round(10*time.Millisecond), r.ok, r.failed)
	// The program's arrival empties the driver's ring.
	if took < 1500*time.Millisecond || r.ok < 1000 || r.failed > 4 {
		t.Errorf("first failure: %s\n%s", r.first, d.logs.String())
	}
	if through != 0 {
		t.Errorf("%d queries went through the kernel's network stack after the start", through)
	}
}

// takeQueue binds an AF_XDP socket to a queue of gx1 in a namespace, for some time.
func takeQueue(t *testing.T, ns string, queue uint32, hold time.Duration) {
	bound := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // and never unlock it: the thread ends in the other namespace
		bound <- func() error {
			f, err := os.Open("/run/netns/" + ns)
			if err != nil {
				return err
			}
			defer f.Close()
			if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
				return err
			}
			dev, err := net.InterfaceByName("gx1")
			if err != nil {
				return err
			}
			fd, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			time.AfterFunc(hold, func() { _ = unix.Close(fd) })
			mem, err := unix.Mmap(-1, 0, 1<<16, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
			if err != nil {
				return err
			}
			reg := unix.XDPUmemReg{Addr: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: uint64(len(mem)), Size: 4096}
			if _, _, errno := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), unix.SOL_XDP, unix.XDP_UMEM_REG, uintptr(unsafe.Pointer(&reg)), unsafe.Sizeof(reg), 0); errno != 0 {
				return errno
			}
			for _, opt := range []int{unix.XDP_UMEM_FILL_RING, unix.XDP_UMEM_COMPLETION_RING, unix.XDP_RX_RING} {
				if err := unix.SetsockoptInt(fd, unix.SOL_XDP, opt, 16); err != nil {
					return err
				}
			}
			return unix.Bind(fd, &unix.SockaddrXDP{Ifindex: uint32(dev.Index), QueueID: queue})
		}()
	}()
	if err := <-bound; err != nil {
		t.Fatal(err)
	}
}
