package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestCUEConfig: gslbd runs from a CUE file whose comprehension generates
// the domains, and a reload with a schema violation is rejected with the
// file position in the log while the old configuration keeps serving.
func TestCUEConfig(t *testing.T) {
	const cueCfg = `
_apps: ["api", "www", "img", "cdn"]
zones: [{name: "gslb.test", ns: ["ns1.example.net", "ns2.example.net"]}]
domains: [for i, a in _apps {
	name: "\(a).gslb.test"
	backends: [{addr: "192.0.2.\(i+1)"}]
}]
`
	dir := t.TempDir()
	path := filepath.Join(dir, "gslb.cue")
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	admin := fmt.Sprintf("127.0.0.1:%d", freePort(t, "127.0.0.1"))
	listen := fmt.Sprintf("listen: {dns: [%q], admin: %q}\n", dnsAddr, admin)
	writeFile(t, path, listen+cueCfg)
	d := startDaemonAt(t, "", dnsAddr, admin, func(c *exec.Cmd) {
		c.Args = []string{gslbdBin, "-config", path} // the .cue file, not the harness's YAML
	})
	for i, a := range []string{"api", "www", "img", "cdn"} {
		if got := addrs(d.query("udp", q(a+".gslb.test", dns.TypeA))); len(got) != 1 || got[0] != fmt.Sprintf("192.0.2.%d", i+1) {
			t.Fatalf("%s: %v", a, got)
		}
	}

	writeFile(t, path, listen+strings.Replace(cueCfg, `"192.0.2.\(i+1)"`, `"192.0.2.\(i+300)"`, 1))
	d.signal(syscall.SIGHUP)
	eventually(t, 5*time.Second, "schema rejection logged", func() error {
		logs := d.logs.String()
		if !strings.Contains(logs, "reload rejected") || !strings.Contains(logs, "net.IP") || !strings.Contains(logs, "gslb.cue:") {
			return fmt.Errorf("not yet")
		}
		return nil
	})
	if got := addrs(d.query("udp", q("api.gslb.test", dns.TypeA))); len(got) != 1 || got[0] != "192.0.2.1" {
		t.Fatalf("old configuration stopped serving: %v", got)
	}
	d.stop(5 * time.Second)
}

// TestConfigGenerations: like vcl.list / vcl.use, every applied
// configuration is retained; switching back to an earlier one is instant
// and needs no file.
func TestConfigGenerations(t *testing.T) {
	good := zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
	bad := zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.99}]}]\n"
	d := startDaemon(t, good)
	d.reload(bad) // a valid but wrong deploy
	eventually(t, 5*time.Second, "bad deploy live", func() error {
		if a := addrs(d.query("udp", q("app.gslb.test", dns.TypeA))); len(a) != 1 || a[0] != "192.0.2.99" {
			return fmt.Errorf("%v", a)
		}
		return nil
	})

	var gens []struct {
		ID     uint64 `json:"id"`
		SHA256 string `json:"sha256"`
		Active bool   `json:"active"`
	}
	getJSON(t, "http://"+d.Admin+"/api/v1/config/generations", &gens)
	if len(gens) != 2 || !gens[1].Active || gens[0].SHA256 == gens[1].SHA256 {
		t.Fatalf("generations: %+v", gens)
	}

	start := time.Now()
	req, err := http.NewRequest(http.MethodPost, "http://"+d.Admin+"/api/v1/config/use?generation="+fmt.Sprint(gens[0].ID), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e2eAdminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("use: %v %v", err, resp)
	}
	_ = resp.Body.Close()
	if a := addrs(d.query("udp", q("app.gslb.test", dns.TypeA))); len(a) != 1 || a[0] != "192.0.2.1" {
		t.Fatalf("after switching back: %v", a)
	}
	t.Logf("rolled back in %v", time.Since(start))
	if g := d.status().Generation; g != gens[0].ID {
		t.Fatalf("active generation %d, want %d", g, gens[0].ID)
	}
	req, _ = http.NewRequest(http.MethodPost, "http://"+d.Admin+"/api/v1/config/use?generation=99", nil)
	req.Header.Set("Authorization", "Bearer "+e2eAdminToken)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown generation: %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	d.stop(5 * time.Second)
}

// TestQueryLog: the VSL-style live log streams exactly the queries its
// filter selects, with correct fields; a bad filter is rejected with its
// column; a reader that never reads costs the query path nothing.
func TestQueryLog(t *testing.T) {
	d := startDaemon(t, staticConfig())
	filter := `rcode == NXDOMAIN and transport eq udp and qname ~ "^miss[0-9]"`
	lines := streamLog(t, d, filter, 3)

	time.Sleep(200 * time.Millisecond)              // reader attached
	d.query("tcp", q("miss1.gslb.test", dns.TypeA)) // wrong transport
	d.query("udp", q("app.gslb.test", dns.TypeA))   // NOERROR
	d.query("udp", q("other.gslb.test", dns.TypeA)) // wrong name
	for i := range 3 {
		d.query("udp", withECS(q(fmt.Sprintf("Miss%d.GSLB.test", i), dns.TypeAAAA), "10.9.8.0/24"))
	}
	got := collect(t, lines, 3, 5*time.Second)
	for i, l := range got {
		var rec struct {
			Qname, Qtype, Rcode, Transport, Client, ECS string
			EDNS                                        bool
		}
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
		if rec.Qname != fmt.Sprintf("miss%d.gslb.test.", i) || rec.Qtype != "AAAA" || rec.Rcode != "NXDOMAIN" ||
			rec.Transport != "udp" || rec.Client != "127.0.0.1" || rec.ECS != "10.9.8.0/24" || !rec.EDNS {
			t.Fatalf("record %d: %+v", i, rec)
		}
	}

	resp, err := http.Get("http://" + d.Admin + "/api/v1/log?q=" + url.QueryEscape("rcode == NOPE"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "column 10") {
		t.Fatalf("bad filter: %d %s", resp.StatusCode, body)
	}

	// A reader that selects everything and never reads: queries must not
	// notice; the hub drops lines for it and says so.
	stuck, err := http.Get("http://" + d.Admin + "/api/v1/log")
	if err != nil {
		t.Fatal(err)
	}
	defer stuck.Body.Close()
	l := startLoad(d.DNS, "app.gslb.test", 8, map[string]bool{"192.0.2.1": true, "192.0.2.2": true})
	time.Sleep(2 * time.Second)
	l.halt(t, "queries with a stuck log reader")
	if v := d.metric(`gslb_querylog_dropped_total{stage="line"}`); v == 0 {
		t.Fatal("a stuck reader should cost dropped lines, not blocked queries")
	}
	d.stop(5 * time.Second)
}

func streamLog(t *testing.T, d *daemon, filter string, limit int) <-chan string {
	t.Helper()
	resp, err := http.Get(fmt.Sprintf("http://%s/api/v1/log?limit=%d&q=%s", d.Admin, limit, url.QueryEscape(filter)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("log: %d", resp.StatusCode)
	}
	out := make(chan string, 100)
	var once sync.Once
	go func() {
		defer once.Do(func() { close(out) })
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			out <- sc.Text()
		}
	}()
	return out
}

func collect(t *testing.T, lines <-chan string, n int, timeout time.Duration) []string {
	t.Helper()
	var got []string
	deadline := time.After(timeout)
	for len(got) < n {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("stream ended after %d lines: %v", len(got), got)
			}
			got = append(got, l)
		case <-deadline:
			t.Fatalf("got %d of %d lines: %v", len(got), n, got)
		}
	}
	select {
	case l, ok := <-lines:
		if ok {
			t.Fatalf("unexpected extra line %q (limit not honoured or filter too wide)", l)
		}
	case <-time.After(300 * time.Millisecond):
	}
	return got
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func getJSON(t *testing.T, u string, v any) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}
