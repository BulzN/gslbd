package e2e

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestReload checks SIGHUP: new config applies atomically, health state
// survives (no flap), invalid config is rejected and the old one keeps
// serving, removed domains disappear.
func TestReload(t *testing.T) {
	b1 := newBackend(t, "127.0.0.61")
	base := zone + fastCheck + "domains:\n  - name: app.gslb.test\n    check: web\n    on_all_down: servfail\n    backends: [" + b1.yaml("") + "]\n"
	d := startDaemon(t, base)
	app := func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }
	d.waitAnswers(5*time.Second, app, b1.IP)

	// While the reload happens, the strict domain must never SERVFAIL: a
	// reload that reset health to "unknown" would cause exactly that.
	d.reload(base + "  - name: new.gslb.test\n    backends: [{addr: 192.0.2.77}]\n")
	eventually(t, 5*time.Second, "generation 2", func() error {
		if r := d.query("udp", app()); r.Rcode != dns.RcodeSuccess {
			t.Fatalf("app.gslb.test answered %s during reload", dns.RcodeToString[r.Rcode])
		}
		if g := d.status().Generation; g != 2 {
			return fmt.Errorf("generation %d", g)
		}
		return nil
	})
	if a := addrs(d.query("udp", q("new.gslb.test", dns.TypeA))); len(a) != 1 || a[0] != "192.0.2.77" {
		t.Fatalf("added domain: %v", a)
	}

	d.reload("zones: [this is not valid")
	eventually(t, 5*time.Second, "rejected reload logged", func() error {
		if !strings.Contains(d.logs.String(), "reload rejected") {
			return fmt.Errorf("not yet")
		}
		return nil
	})
	if g := d.status().Generation; g != 2 {
		t.Fatalf("rejected reload changed generation to %d", g)
	}
	if a := addrs(d.query("udp", q("new.gslb.test", dns.TypeA))); len(a) != 1 {
		t.Fatalf("old config stopped serving after a rejected reload: %v", a)
	}

	d.reload(base)
	eventually(t, 5*time.Second, "removed domain", func() error {
		if r := d.query("udp", q("new.gslb.test", dns.TypeA)); r.Rcode != dns.RcodeNameError {
			return fmt.Errorf("rcode %s", dns.RcodeToString[r.Rcode])
		}
		return nil
	})
	d.stop(5 * time.Second)
}

// TestGracefulShutdown: SIGTERM exits promptly and cleanly even with idle
// TCP clients connected (the idle timeout is 10s; shutdown must not wait).
func TestGracefulShutdown(t *testing.T) {
	d := startDaemon(t, staticConfig())
	conn, err := net.Dial("tcp", d.DNS)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	d.stop(2 * time.Second)
	t.Logf("shutdown took %v", time.Since(start))
}

// runLoad sends queries from workers goroutines until stop is closed. Each
// query uses a fresh socket, so the kernel spreads flows across every
// SO_REUSEPORT socket of every process bound to the port.
func runLoad(addr string, workers int, stop <-chan struct{}) (ok, failed *atomic.Int64, firstErr func() string, wait func()) {
	ok, failed = &atomic.Int64{}, &atomic.Int64{}
	var mu sync.Mutex
	errText := ""
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &dns.Client{Net: "udp", Timeout: time.Second}
			for {
				select {
				case <-stop:
					return
				default:
				}
				r, _, err := c.Exchange(q("app.gslb.test", dns.TypeA), addr)
				if errors.Is(err, syscall.ECONNREFUSED) {
					// Linux finds no socket for one in a million datagrams when others on
					// the host connect sockets all the time, as this does: one that moves
					// in the hash table takes the lookup along to another chain. Seen with
					// a plain echo server too. If the server is gone, this fails again.
					r, _, err = c.Exchange(q("app.gslb.test", dns.TypeA), addr)
				}
				if err == nil && (r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1) {
					err = fmt.Errorf("bad answer: %v", r)
				}
				if err != nil {
					failed.Add(1)
					mu.Lock()
					if errText == "" {
						errText = err.Error()
					}
					mu.Unlock()
					continue
				}
				ok.Add(1)
			}
		}()
	}
	return ok, failed, func() string { mu.Lock(); defer mu.Unlock(); return errText }, wg.Wait
}

// waitExit reaps pid (a re-parented upgrade child) and returns its exit
// status.
func waitExit(t *testing.T, pid int, timeout time.Duration) syscall.WaitStatus {
	t.Helper()
	done := make(chan syscall.WaitStatus, 1)
	go func() {
		var ws syscall.WaitStatus
		for {
			if _, err := syscall.Wait4(pid, &ws, 0, nil); err != syscall.EINTR {
				break
			}
		}
		done <- ws
	}()
	select {
	case ws := <-done:
		return ws
	case <-time.After(timeout):
		t.Fatalf("process %d did not exit within %v", pid, timeout)
		return 0
	}
}

// TestZeroLossUpgrade upgrades gslbd twice in a row with SIGUSR2 under
// continuous load. The new process inherits the sockets, so not one query
// may fail. It also proves the admin listener moves and the upgraded
// process can itself be upgraded and stopped cleanly.
func TestZeroLossUpgrade(t *testing.T) {
	d := startDaemon(t, zone+"domains:\n  - name: app.gslb.test\n    backends: [{addr: 192.0.2.1}]\n")
	pids := []int{d.status().PID}

	stop := make(chan struct{})
	ok, failed, firstErr, wait := runLoad(d.DNS, 16, stop)
	time.Sleep(300 * time.Millisecond)

	for round := range 2 {
		cur := pids[len(pids)-1]
		before := ok.Load()
		if err := syscall.Kill(cur, syscall.SIGUSR2); err != nil {
			t.Fatal(err)
		}
		if round == 0 {
			select { // the harness's own child
			case <-d.done:
			case <-time.After(30 * time.Second):
				t.Fatal("old process did not exit after SIGUSR2")
			}
			if d.waitErr != nil {
				t.Fatalf("old process exited with %v", d.waitErr)
			}
		} else if ws := waitExit(t, cur, 30*time.Second); ws.ExitStatus() != 0 {
			t.Fatalf("process %d exited with %v", cur, ws)
		}
		next := d.status().PID // same admin address: the listener was inherited
		if next == cur {
			t.Fatalf("round %d: pid unchanged after upgrade", round)
		}
		pids = append(pids, next)
		t.Cleanup(func() { _ = syscall.Kill(next, syscall.SIGKILL) })
		time.Sleep(300 * time.Millisecond)
		t.Logf("round %d: pid %d -> %d, %d queries answered meanwhile", round, cur, next, ok.Load()-before)
	}
	close(stop)
	wait()

	last := pids[len(pids)-1]
	_ = syscall.Kill(last, syscall.SIGTERM)
	if ws := waitExit(t, last, 10*time.Second); ws.ExitStatus() != 0 {
		t.Fatalf("final process exited with %v", ws)
	}
	logs := d.logs.String()
	if strings.Contains(logs, "DATA RACE") || strings.Count(logs, "upgrade: new process is serving") != 2 {
		t.Fatalf("unexpected logs:\n%s", logs)
	}
	t.Logf("queries ok=%d failed=%d across 2 upgrades (pids %v)", ok.Load(), failed.Load(), pids)
	if failed.Load() != 0 {
		t.Fatalf("%d queries failed across the upgrades; first: %s", failed.Load(), firstErr())
	}
	if ok.Load() < 1000 {
		t.Fatalf("only %d queries answered; the load did not run", ok.Load())
	}
}

// TestWildcardBindReplySource binds 0.0.0.0 and queries a second local
// address from a connected socket. The reply must come from the address the
// query was sent to, or resolvers (and connected sockets) discard it. This
// is the anycast / multi-homed host case.
func TestWildcardBindReplySource(t *testing.T) {
	port := freePort(t, "0.0.0.0")
	d := startDaemonAt(t, staticConfig(), fmt.Sprintf("0.0.0.0:%d", port), fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1")))

	for _, target := range []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"} {
		conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}, &net.UDPAddr{IP: net.ParseIP(target), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := q("app.gslb.test", dns.TypeA).Pack()
		_, _ = conn.Write(raw)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1500)
		n, err := conn.Read(buf) // a connected socket drops replies from any other source
		_ = conn.Close()
		if err != nil {
			t.Fatalf("query to %s: no reply from %s (reply left from the wrong source address?): %v", target, target, err)
		}
		var r dns.Msg
		if err := r.Unpack(buf[:n]); err != nil || len(r.Answer) != 1 {
			t.Fatalf("query to %s: %v %v", target, err, &r)
		}
	}
	if resp, err := http.Get("http://" + d.Admin + "/healthz"); err == nil {
		_ = resp.Body.Close()
	}
	d.stop(5 * time.Second)
}
