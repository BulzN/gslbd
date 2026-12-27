// Package e2e tests the real gslbd binary: built with the race detector,
// started as a process, configured by file, driven over real UDP/TCP
// sockets, real HTTP health checks and real signals.
//
// The suite runs on Linux, which is the production target. The loopback
// range 127.0.0.0/8 gives each backend its own address. On macOS, run
// `make e2e`, which runs the suite in Docker.
package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var gslbdBin string

func TestMain(m *testing.M) {
	if runtime.GOOS != "linux" {
		fmt.Println("e2e: skipped, Linux only (run: make e2e)")
		os.Exit(0)
	}
	// Orphans re-parent to this process, so the process a SIGUSR2 upgrade
	// starts can be reaped and its exit status checked.
	setSubreaper()
	// A race reported by the binary kills it at once; and don't sleep 1s at
	// exit (the race runtime default), which would distort shutdown timing.
	_ = os.Setenv("GORACE", "halt_on_error=1 atexit_sleep_ms=50")
	dir, err := os.MkdirTemp("", "gslbd-e2e")
	if err != nil {
		panic(err)
	}
	gslbdBin = filepath.Join(dir, "gslbd")
	args := []string{"build", "-o", gslbdBin}
	if os.Getenv("E2E_NORACE") == "" {
		args = append(args, "-race") // races in the real binary under real traffic fail the run
	}
	build := exec.Command("go", append(args, "github.com/BulzN/gslbd/cmd/gslbd")...)
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e: build gslbd:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// logFile is process output in a file. A file, not a pipe: a process
// started by an upgrade inherits it, and a pipe would make exec.Cmd.Wait
// block until that grandchild exits too.
type logFile struct{ path string }

func (l logFile) String() string {
	b, _ := os.ReadFile(l.path)
	return string(b)
}

// daemon is one running gslbd process.
type daemon struct {
	t       *testing.T
	cmd     *exec.Cmd
	cfgPath string
	listen  string // listen block, kept across reloads
	DNS     string // host:port, UDP and TCP
	Admin   string // host:port
	logs    logFile
	done    chan struct{}
	waitErr error
}

// given has the ports that freePort has returned. The kernel may offer a port
// again as soon as it is closed, and then the DNS and the admin address of a
// gslbd would be the same (1 in 43,000 pairs).
var given sync.Map

// freePort returns a port free for both UDP and TCP on ip, a new one each time.
func freePort(t *testing.T, ip string) int {
	t.Helper()
	for range 50 {
		u, err := net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal(err)
		}
		port := u.LocalAddr().(*net.UDPAddr).Port
		l, err := net.Listen("tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
		_ = u.Close()
		if err != nil {
			continue
		}
		_ = l.Close()
		if _, again := given.LoadOrStore(port, true); !again {
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// listenSection returns the listen block for a DNS and an admin address.
func listenSection(dnsAddr, adminAddr string) string {
	return fmt.Sprintf("listen: {dns: [%q], admin: %q}\n", dnsAddr, adminAddr)
}

// startDaemon writes cfg (without a listen block) and starts gslbd on fresh
// ports. It returns once /readyz answers 200.
func startDaemon(t *testing.T, cfg string) *daemon {
	t.Helper()
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	return startDaemonAt(t, cfg, dnsAddr, fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1")))
}

// startDaemonWith is startDaemon with options applied to the command
// (environment, resource limits) before it starts.
func startDaemonWith(t *testing.T, cfg string, opts ...func(*exec.Cmd)) *daemon {
	t.Helper()
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	return startDaemonAt(t, cfg, dnsAddr, fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1")), opts...)
}

func startDaemonAt(t *testing.T, cfg, dnsAddr, adminAddr string, opts ...func(*exec.Cmd)) *daemon {
	t.Helper()
	d := &daemon{t: t, DNS: dnsAddr, Admin: adminAddr, logs: logFile{filepath.Join(t.TempDir(), "gslbd.log")}, done: make(chan struct{})}
	if host, port, _ := net.SplitHostPort(dnsAddr); host == "0.0.0.0" || host == "" {
		d.DNS = net.JoinHostPort("127.0.0.1", port)
	}
	d.cfgPath = filepath.Join(t.TempDir(), "gslb.yaml")
	d.listen = listenSection(dnsAddr, adminAddr)
	d.writeConfig(d.listen + cfg)
	out, err := os.Create(d.logs.path)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close() // the child keeps its own descriptor
	d.cmd = exec.Command(gslbdBin, "-config", d.cfgPath)
	d.cmd.Stdout, d.cmd.Stderr = out, out
	for _, o := range opts {
		o(d.cmd)
	}
	env := d.cmd.Env
	if env == nil {
		env = os.Environ()
	}
	d.cmd.Env = append(env, "GSLBD_ADMIN_TOKEN="+e2eAdminToken)
	if err := d.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { d.waitErr = d.cmd.Wait(); close(d.done) }()
	t.Cleanup(func() {
		select {
		case <-d.done:
		default:
			_ = d.cmd.Process.Kill()
			<-d.done
		}
		if t.Failed() {
			t.Logf("gslbd %s output:\n%s", d.DNS, d.logs.String())
		}
	})
	eventually(t, 15*time.Second, "gslbd ready", func() error {
		select {
		case <-d.done:
			return fmt.Errorf("gslbd exited early: %w", d.waitErr)
		default:
		}
		resp, err := http.Get("http://" + d.Admin + "/readyz")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("readyz %d", resp.StatusCode)
		}
		return nil
	})
	return d
}

func (d *daemon) writeConfig(content string) {
	d.t.Helper()
	if err := os.WriteFile(d.cfgPath, []byte(content), 0o600); err != nil {
		d.t.Fatal(err)
	}
}

// reload rewrites the configuration (keeping the listen block) and sends
// SIGHUP.
func (d *daemon) reload(cfg string) {
	d.t.Helper()
	d.writeConfig(d.listen + cfg)
	d.signal(syscall.SIGHUP)
}

// signal sends sig to the process.
func (d *daemon) signal(sig os.Signal) {
	d.t.Helper()
	if err := d.cmd.Process.Signal(sig); err != nil {
		d.t.Fatal(err)
	}
}

// stop sends SIGTERM and requires a clean, race-free exit within timeout.
func (d *daemon) stop(timeout time.Duration) {
	d.t.Helper()
	d.signal(syscall.SIGTERM)
	select {
	case <-d.done:
	case <-time.After(timeout):
		d.t.Fatalf("gslbd did not exit within %v of SIGTERM", timeout)
	}
	if d.waitErr != nil {
		d.t.Fatalf("gslbd exited with %v", d.waitErr)
	}
	if strings.Contains(d.logs.String(), "DATA RACE") {
		d.t.Fatal("data race reported by gslbd")
	}
}

// status fetches GET /api/v1/status.
func (d *daemon) status() statusDoc {
	d.t.Helper()
	var s statusDoc
	resp, err := http.Get("http://" + d.Admin + "/api/v1/status")
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		d.t.Fatal(err)
	}
	return s
}

type statusDoc struct {
	PID        int    `json:"pid"`
	Generation uint64 `json:"generation"`
	Domains    []struct {
		Name     string `json:"name"`
		Backends []struct {
			Addr          string  `json:"addr"`
			Up            bool    `json:"up"`
			Checked       bool    `json:"checked"`
			LocalUp       bool    `json:"local_up"`
			Pin           string  `json:"pin"`
			WeightPercent int     `json:"weight_percent"`
			Capacity      int     `json:"capacity"`
			Answers       uint64  `json:"answers"`
			AnswerShare   float64 `json:"answer_share"`
			WeightShare   float64 `json:"weight_share"`
			Region        string  `json:"region"`
			Health        *struct {
				Checked bool   `json:"checked"`
				Error   string `json:"error"`
			} `json:"health"`
		} `json:"backends"`
	} `json:"domains"`
}

// metric returns a Prometheus sample: the exact series when series has
// labels, otherwise the sum of every series of that metric name.
func (d *daemon) metric(series string) float64 {
	d.t.Helper()
	resp, err := http.Get("http://" + d.Admin + "/metrics")
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	total, found := 0.0, false
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		name, rest, ok := strings.Cut(line, " ")
		if !ok || (name != series && (strings.Contains(series, "{") || !strings.HasPrefix(name, series+"{"))) {
			continue
		}
		var f float64
		_, _ = fmt.Sscan(rest, &f)
		total, found = total+f, true
	}
	if !found {
		d.t.Fatalf("metric %s not found", series)
	}
	return total
}

// query sends one query and fails the test on transport errors.
func (d *daemon) query(network string, m *dns.Msg) *dns.Msg {
	d.t.Helper()
	c := &dns.Client{Net: network, Timeout: 2 * time.Second, UDPSize: 4096}
	r, _, err := c.Exchange(m, d.DNS)
	if err != nil {
		d.t.Fatalf("%s query %s: %v", network, m.Question[0].Name, err)
	}
	return r
}

func q(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	return m
}

// withECS adds an EDNS Client Subnet option for cidr.
func withECS(m *dns.Msg, cidr string) *dns.Msg {
	p := netip.MustParsePrefix(cidr)
	family := uint16(1)
	if p.Addr().Is6() {
		family = 2
	}
	m.SetEdns0(1232, false)
	opt := m.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family,
		SourceNetmask: uint8(p.Bits()), Address: net.IP(p.Addr().AsSlice())})
	return m
}

// addrs returns the A/AAAA addresses of an answer.
func addrs(r *dns.Msg) []string {
	var out []string
	for _, rr := range r.Answer {
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, v.A.String())
		case *dns.AAAA:
			out = append(out, v.AAAA.String())
		}
	}
	return out
}

// answerSet runs n queries and returns how often each address was answered.
func (d *daemon) answerSet(n int, mk func() *dns.Msg) map[string]int {
	d.t.Helper()
	seen := map[string]int{}
	for range n {
		for _, a := range addrs(d.query("udp", mk())) {
			seen[a]++
		}
	}
	return seen
}

// waitAnswers waits until n queries are answered from exactly the want set.
func (d *daemon) waitAnswers(timeout time.Duration, mk func() *dns.Msg, want ...string) time.Duration {
	d.t.Helper()
	start := time.Now()
	eventually(d.t, timeout, fmt.Sprintf("answers %v", want), func() error {
		got := d.answerSet(60, mk)
		if len(got) != len(want) {
			return fmt.Errorf("got %v", got)
		}
		for _, w := range want {
			if got[w] == 0 {
				return fmt.Errorf("got %v", got)
			}
		}
		return nil
	})
	return time.Since(start)
}

// waitUp waits until the status API reports every addr with the given
// health verdict.
func (d *daemon) waitUp(timeout time.Duration, up bool, addrs ...string) {
	d.t.Helper()
	eventually(d.t, timeout, fmt.Sprintf("%v up=%v", addrs, up), func() error {
		state := map[string]bool{}
		for _, dom := range d.status().Domains {
			for _, b := range dom.Backends {
				state[b.Addr] = b.Up
			}
		}
		for _, a := range addrs {
			if v, ok := state[a]; !ok || v != up {
				return fmt.Errorf("%s: up=%v known=%v", a, v, ok)
			}
		}
		return nil
	})
}

// eventually retries f every 20ms until it succeeds or timeout passes.
func eventually(t *testing.T, timeout time.Duration, what string, f func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s: %v", timeout, what, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// backend is an HTTP health endpoint on its own loopback address.
type backend struct {
	IP    string
	Port  int
	code  atomic.Int32
	delay atomic.Int64 // response delay, ns
	body  atomic.Value // string written after the status; "" when unset
	srv   *http.Server
	ln    net.Listener
}

func newBackend(t *testing.T, ip string) *backend {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	b := &backend{IP: ip, Port: ln.Addr().(*net.TCPAddr).Port, ln: ln}
	b.code.Store(http.StatusOK)
	b.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(time.Duration(b.delay.Load()))
			w.WriteHeader(int(b.code.Load()))
			if s, _ := b.body.Load().(string); s != "" {
				_, _ = io.WriteString(w, s)
			}
		}),
		ReadHeaderTimeout: time.Second,
	}
	go func() { _ = b.srv.Serve(ln) }()
	t.Cleanup(func() { _ = b.srv.Close() })
	return b
}

func (b *backend) setStatus(code int) { b.code.Store(int32(code)) } //nolint:gosec // HTTP status codes fit

// setBody sets the response body of every later answer.
func (b *backend) setBody(s string) { b.body.Store(s) }

// kill closes the listener: probes now get connection refused.
func (b *backend) kill() { _ = b.srv.Close() }

// yaml renders the backend for a config, with extra fields appended.
func (b *backend) yaml(extra string) string {
	if extra != "" {
		extra = ", " + extra
	}
	return fmt.Sprintf("{addr: %q, port: %d%s}", b.IP, b.Port, extra)
}

// fastCheck is a health check that converges in a few hundred milliseconds.
const fastCheck = "checks: {web: {type: http, path: /health, interval: 100ms, timeout: 80ms, rise: 2, fall: 2}}\n"

const zone = "zones: [{name: gslb.test, ns: [ns1.example.net, ns2.example.net], minimum: 60}]\n"

// e2eAdminToken is the shared admin token every test daemon is started with.
const e2eAdminToken = "e2e-admin-token-0123456789abcdef-not-secret"

func jsonDecode(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }
