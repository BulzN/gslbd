package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestChaosAnycastBGP runs the whole announcement path with real BGP: gslbd
// puts its anycast route into a kernel table, a BIRD on the same host
// exports that table over eBGP, and a second BIRD in another network
// namespace (the "router") installs what it learns. The router's own
// routing table is the verdict. It checks the announcement, a withdrawal
// when the DNS self-check stops answering (the listen address vanishes),
// the return, a withdrawal on SIGKILL with no cleanup code running (the
// TUN device dies with the process), no gap across a SIGUSR2 upgrade, and
// a withdrawal at SIGTERM while gslbd still answers through its shutdown
// delay. Needs root, CAP_NET_ADMIN, /dev/net/tun and bird (make chaos).
func TestChaosAnycastBGP(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird not installed (run: make chaos)")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no /dev/net/tun (run: make chaos)")
	}
	const ns, prefix, table = "gslb-bgp", "192.0.2.53/32", "4243"
	cleanup := func() {
		_ = exec.Command("ip", "link", "del", "gb0").Run()
		_ = exec.Command("ip", "netns", "del", ns).Run()
		_ = exec.Command("ip", "addr", "del", "10.99.1.53/32", "dev", "lo").Run()
	}
	cleanup()
	if out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput(); err != nil {
		t.Skipf("cannot create a network namespace (run: make chaos): %v %s", err, out)
	}
	t.Cleanup(cleanup)
	sh(t, "ip", "link", "add", "gb0", "type", "veth", "peer", "name", "gb1", "netns", ns)
	sh(t, "ip", "addr", "add", "10.99.0.1/30", "dev", "gb0")
	sh(t, "ip", "link", "set", "gb0", "up")
	sh(t, "ip", "-n", ns, "addr", "add", "10.99.0.2/30", "dev", "gb1")
	sh(t, "ip", "-n", ns, "link", "set", "gb1", "up")
	sh(t, "ip", "-n", ns, "link", "set", "lo", "up")
	// The DNS listen address, on its own so the test can take it away.
	sh(t, "ip", "addr", "add", "10.99.1.53/32", "dev", "lo")

	dir := t.TempDir()
	bird := func(name, conf string, netns bool) {
		path := filepath.Join(dir, name+".conf")
		writeFile(t, path, conf)
		args := []string{"bird", "-f", "-c", path, "-s", filepath.Join(dir, name+".ctl")}
		if netns {
			args = append([]string{"ip", "netns", "exec", ns}, args...)
		}
		c := exec.Command(args[0], args[1:]...)
		logPath := filepath.Join(dir, name+".log")
		out, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		c.Stdout, c.Stderr = out, out
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = c.Process.Kill()
			_ = c.Wait()
			_ = out.Close()
			if t.Failed() {
				b, _ := os.ReadFile(logPath)
				t.Logf("%s:\n%s", name, b)
			}
		})
	}
	// The host's BIRD learns gslbd's table and exports it. scan time 1:
	// when a device is deleted, IPv4 flushes its routes without a netlink
	// message, so only a rescan sees them go.
	bird("host", `log stderr all;
router id 10.99.0.1;
protocol device { scan time 1; }
protocol kernel gslb {
	kernel table `+table+`;
	learn;
	scan time 1;
	ipv4 { import all; export none; };
}
protocol bgp up {
	local 10.99.0.1 as 65001;
	neighbor 10.99.0.2 as 65000;
	hold time 3; keepalive time 1; connect retry time 1;
	ipv4 { import none; export where proto = "gslb"; };
}
`, false)
	bird("router", `log stderr all;
router id 10.99.0.2;
protocol device {}
protocol kernel { ipv4 { import none; export all; }; }
protocol bgp down {
	local 10.99.0.2 as 65000;
	neighbor 10.99.0.1 as 65001;
	hold time 3; keepalive time 1; connect retry time 1;
	ipv4 { import all; export none; };
}
`, true)

	routed := func() bool {
		out, _ := exec.Command("ip", "-n", ns, "route", "show", prefix).CombinedOutput()
		return strings.Contains(string(out), "via 10.99.0.1")
	}
	wait := func(what string, want bool, timeout time.Duration) time.Duration {
		t.Helper()
		start := time.Now()
		eventually(t, timeout, what, func() error {
			if routed() != want {
				return fmt.Errorf("router has the route: %v", !want)
			}
			return nil
		})
		return time.Since(start)
	}

	be := newBackend(t, "127.0.0.94")
	cfg := zone + fastCheck + fmt.Sprintf(`anycast: {prefixes: [%s], table: %s, interval: 200ms}
lifecycle: {shutdown_delay: 3s}
domains:
  - name: app.gslb.test
    check: web
    backends: [%s]
`, prefix, table, be.yaml(""))
	start := func() *daemon {
		return startDaemonAt(t, cfg, fmt.Sprintf("10.99.1.53:%d", freePort(t, "10.99.1.53")), fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1")))
	}
	d := start()
	t.Logf("announced: router has the route %v after gslbd was ready", wait("announcement", true, 30*time.Second))
	if v := d.metric("gslb_anycast_announced"); v != 1 {
		t.Fatalf("gslb_anycast_announced = %v", v)
	}

	// The DNS self-check stops answering: withdrawn after Fall checks.
	sh(t, "ip", "addr", "del", "10.99.1.53/32", "dev", "lo")
	t.Logf("self-check failing: withdrawn in %v", wait("withdrawal on a failing self-check", false, 10*time.Second))
	sh(t, "ip", "addr", "add", "10.99.1.53/32", "dev", "lo")
	t.Logf("self-check back: announced in %v", wait("announcement after recovery", true, 10*time.Second))

	// SIGKILL: no code of gslbd runs, the kernel deletes the device.
	d.signal(syscall.SIGKILL)
	<-d.done
	t.Logf("SIGKILL: withdrawn in %v", wait("withdrawal after SIGKILL", false, 10*time.Second))

	// SIGUSR2 upgrade: the route must not leave the router's table at any
	// point between the old process and the new one.
	d = start()
	wait("announcement after restart", true, 10*time.Second)
	var gaps atomic.Int64
	stopWatch := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-stopWatch:
				return
			default:
			}
			if !routed() {
				gaps.Add(1)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	old := d.status().PID
	d.signal(syscall.SIGUSR2)
	select {
	case <-d.done:
	case <-time.After(30 * time.Second):
		t.Fatal("old process did not exit after SIGUSR2")
	}
	next := d.status().PID
	if next == old {
		t.Fatal("pid unchanged after upgrade")
	}
	t.Cleanup(func() { _ = syscall.Kill(next, syscall.SIGKILL) })
	time.Sleep(4 * time.Second) // past a BIRD rescan and a BGP hold time
	close(stopWatch)
	<-watched
	if n := gaps.Load(); n != 0 {
		t.Fatalf("the route left the router %d times across the upgrade", n)
	}

	// SIGTERM: withdrawn at once, while gslbd still answers through its
	// 3 s shutdown delay.
	sent := time.Now()
	if err := syscall.Kill(next, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	took := wait("withdrawal at SIGTERM", false, 10*time.Second)
	if syscall.Kill(next, 0) != nil {
		t.Fatalf("gslbd exited before the route was withdrawn (%v after SIGTERM)", took)
	}
	d.query("udp", q("app.gslb.test", 1)) // still answering
	t.Logf("SIGTERM: withdrawn in %v, gslbd still serving", took)
	waitExit(t, next, 10*time.Second)
	if since := time.Since(sent); since < 3*time.Second {
		t.Fatalf("gslbd exited %v after SIGTERM, before its shutdown delay", since)
	}
}
