package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFIPS builds gslbd with scripts/fips-build.sh, the same command the
// image runs. That script links GOFIPS140=v1.0.0 and refuses any module id
// other than scripts/fips-module (CMVP certificate #5247). The binary then
// runs with GODEBUG=fips140=only, where any use of a non-approved algorithm
// fails.
// It then signs zones with ECDSA P-256 (algorithm 13) and Ed25519 (15),
// both approved under FIPS 186-5, and two validators verify the answers.
// DNS cookies use SipHash, outside the module: a non-security function
// (anti-spoofing hint, never protection of data), as FIPS 140-3 IG 2.4.A
// allows when documented.
func TestFIPS(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "gslbd-fips")
	root := moduleRoot(t)
	build := exec.Command("sh", filepath.Join(root, "scripts/fips-build.sh"), bin, "-trimpath", "github.com/BulzN/gslbd/cmd/gslbd")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	plain := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plain, []byte("listen: {dns: [\"127.0.0.1:1\"], admin: \"127.0.0.1:1\"}\n"+fmt.Sprintf(signedZones, "", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	keygen := func(zone string, args ...string) string {
		cmd := exec.Command(bin, append([]string{"-config", plain, "-dnssec-keygen", zone, "-keydir", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("keygen in fips140=only: %v: %s", err, out)
		}
		return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	}
	ecdsa := keygen("gslb.test", "-ksk", "-alg", "13")
	ed := keygen("example.net", "-ksk", "-alg", "15")
	cfg := fmt.Sprintf(signedZones, fmt.Sprintf(", dnssec: {keys: [%q]}", ecdsa), fmt.Sprintf(", dnssec: {keys: [%q]}", ed)) +
		"dns: {cookie_secret: 000102030405060708090a0b0c0d0e0f}\n" +
		"domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}, {name: ns1.example.net, backends: [{addr: 192.0.2.53}]}]\n"
	saved := gslbdBin
	gslbdBin = bin
	defer func() { gslbdBin = saved }()
	d := startDaemonWith(t, cfg, func(c *exec.Cmd) { c.Env = append(os.Environ(), "GODEBUG=fips140=only") })
	if !strings.Contains(d.logs.String(), `"fips140":true`) {
		t.Fatalf("FIPS mode not reported:\n%s", d.logs.String())
	}
	mustValidate(t, validators(t, d.DNS, "gslb.test", ecdsa), "app.gslb.test", "A", "192.0.2.1")
	mustValidate(t, validators(t, d.DNS, "gslb.test", ecdsa), "nope.gslb.test", "A", "nxdomain")
	mustValidate(t, validators(t, d.DNS, "example.net", ed), "ns1.example.net", "A", "192.0.2.53")
	// A cookie exchange (SipHash) still works in fips140=only.
	cc := newCookieClient("127.0.0.1")
	for range 3 {
		if err := cc.query(d.DNS); err != nil {
			t.Fatal(err)
		}
	}
	if len(cc.cookie) != 48 {
		t.Fatalf("no server cookie in fips140=only: %q", cc.cookie)
	}
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(d.logs.String(), "panic") || strings.Contains(d.logs.String(), "fips140") && strings.Contains(d.logs.String(), "not approved") {
		t.Fatalf("non-approved cryptography used:\n%s", d.logs.String())
	}
	d.stop(5 * time.Second)
}

// moduleRoot is the directory that holds go.mod. Tests run with the
// package directory as the working directory.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
