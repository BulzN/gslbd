package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestDnstap sends queries through the real binary with dnstap on, collects
// the stream with libfstrm's fstrm_capture (the Frame Streams handshake and
// file format from an independent implementation), and decodes the file
// with BIND's dnstap-read (the protobuf and both DNS messages, independent
// again). A collector that goes away and comes back is reconnected to.
func TestDnstap(t *testing.T) {
	for _, tool := range []string{"fstrm_capture", "dnstap-read"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed (run: make e2e)", tool)
		}
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "dnstap.sock")
	capture := func(out string) *exec.Cmd {
		_ = os.Remove(sock)
		c := exec.Command("fstrm_capture", "-t", "protobuf:dnstap.Dnstap", "-u", sock, "-w", out)
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		eventually(t, 5*time.Second, "fstrm_capture socket", func() error { _, err := os.Stat(sock); return err })
		return c
	}
	finish := func(c *exec.Cmd) {
		_ = c.Process.Signal(syscall.SIGINT) // fstrm_capture closes its file on SIGINT
		_ = c.Wait()
	}
	out1 := filepath.Join(dir, "first.fstrm")
	fc := capture(out1)

	be := newBackend(t, "127.0.0.81")
	cfg := zone + fastCheck + fmt.Sprintf(`dnstap: {address: %q, identity: e2e-ns}
domains:
  - name: app.gslb.test
    check: web
    backends: [%s]
`, sock, be.yaml(""))
	d := startDaemon(t, cfg)
	eventually(t, 5*time.Second, "dnstap connected", func() error {
		if v := d.metric("gslb_dnstap_connected"); v != 1 {
			return fmt.Errorf("connected = %v", v)
		}
		return nil
	})
	d.waitAnswers(5*time.Second, func() *dns.Msg { return q("app.gslb.test", dns.TypeA) }, be.IP)
	before := d.metric(`gslb_dnstap_frames_total{result="sent"}`)
	d.query("tcp", q("app.gslb.test", dns.TypeAAAA))
	if r := d.query("udp", q("nope.gslb.test", dns.TypeA)); r.Rcode != dns.RcodeNameError {
		t.Fatalf("nope.gslb.test: rcode %s", dns.RcodeToString[r.Rcode])
	}
	eventually(t, 5*time.Second, "frames sent", func() error {
		if v := d.metric(`gslb_dnstap_frames_total{result="sent"}`); v < before+4 {
			return fmt.Errorf("sent %v, want %v", v, before+4)
		}
		return nil
	})

	// The collector goes away: frames are dropped and counted, nothing else
	// happens to DNS. It comes back, and gslbd reconnects by itself.
	finish(fc)
	eventually(t, 5*time.Second, "disconnect noticed", func() error {
		d.query("udp", q("app.gslb.test", dns.TypeA)) // a write is what notices
		if v := d.metric("gslb_dnstap_connected"); v != 0 {
			return fmt.Errorf("connected = %v", v)
		}
		return nil
	})
	out2 := filepath.Join(dir, "second.fstrm")
	fc = capture(out2)
	eventually(t, 40*time.Second, "reconnected", func() error {
		if v := d.metric("gslb_dnstap_connected"); v != 1 {
			return fmt.Errorf("connected = %v", v)
		}
		return nil
	})
	sent := d.metric(`gslb_dnstap_frames_total{result="sent"}`)
	d.query("udp", q("app.gslb.test", dns.TypeA))
	eventually(t, 5*time.Second, "frames sent after reconnecting", func() error {
		if v := d.metric(`gslb_dnstap_frames_total{result="sent"}`); v < sent+2 {
			return fmt.Errorf("sent %v, want %v (dropped %v)", v, sent+2, d.metric(`gslb_dnstap_frames_total{result="dropped"}`))
		}
		return nil
	})
	d.stop(5 * time.Second) // STOP, then FINISH from fstrm_capture
	finish(fc)

	read := func(file string, args ...string) string {
		b, err := exec.Command("dnstap-read", append(args, file)...).CombinedOutput()
		if err != nil {
			t.Fatalf("dnstap-read %v %s: %v\n%s", args, file, err, b)
		}
		return string(b)
	}
	short := read(out1)
	for _, want := range []string{
		// auth query and response, client address and (non-zero) port,
		// transport, size, question
		`AQ 127\.0\.0\.1:[1-9][0-9]* -> \? UDP \d+b app\.gslb\.test/IN/A\n`,
		`AR 127\.0\.0\.1:[1-9][0-9]* <- \? UDP \d+b app\.gslb\.test/IN/A\n`,
		`AQ 127\.0\.0\.1:[1-9][0-9]* -> \? TCP \d+b app\.gslb\.test/IN/AAAA\n`,
		`AR 127\.0\.0\.1:[1-9][0-9]* <- \? TCP \d+b app\.gslb\.test/IN/AAAA\n`,
		`AR 127\.0\.0\.1:[1-9][0-9]* <- \? UDP \d+b nope\.gslb\.test/IN/A\n`,
	} {
		if !regexp.MustCompile(want).MatchString(short) {
			t.Errorf("first capture lacks %s:\n%s", want, short)
		}
	}
	full := read(out1, "-y", "-p") // YAML with both messages decoded
	for _, want := range []string{
		"identity: e2e-ns", "version: gslbd ", "type: AUTH_RESPONSE",
		"app.gslb.test.\t\t30\tIN\tA\t" + be.IP, // the answer, parsed by BIND
		"status: NXDOMAIN",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("decoded capture lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("dnstap-read -y -p:\n%s", full)
	}
	if got := read(out2); !strings.Contains(got, "AR 127.0.0.1:") {
		st, _ := os.Stat(out2)
		t.Errorf("nothing captured after the collector came back: %q (%v)", got, st.Size())
	}
}
