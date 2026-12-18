package e2e

import (
	"testing"
	"time"
)

// TestXDPCookieRotation: rotating the cookie secret (RFC 9018 section 5)
// must not strand clients in the kernel filter. A resolver holds a server
// cookie made under secret A. gslbd restarts with secret B and A as the
// previous secret. The resolver's next query still carries the A cookie,
// and the XDP program must count it as proven (it is checked against both
// keys). Without the previous secret configured, the same query is unproven,
// which is the control that shows the test can tell the two apart. Before
// the filter learned the previous secret, every client became unproven at
// the moment of rotation and met the global budget together.
func TestXDPCookieRotation(t *testing.T) {
	requireXDP(t)
	const a, b = "000102030405060708090a0b0c0d0e0f", "f0e0d0c0b0a090807060504030201000"
	env := loEnv()
	base := zone + "domains: [{name: app.gslb.test, backends: [{addr: 192.0.2.1}]}]\n"
	xdp := "xdp: {interface: lo, mode: generic, queries_per_second: 100000, unverified_queries_per_second_per_cpu: 100000}\n"
	cc := newCookieClient(env.cookieSrc)

	// Secret A: learn a server cookie, then use it once so the kernel proves it.
	d := env.start(t, base+"dns: {cookie_secret: "+a+"}\n"+xdp)
	for range 2 {
		if err := cc.query(d.DNS); err != nil {
			t.Fatal(err)
		}
	}
	if len(cc.cookie) != 48 {
		t.Fatalf("no server cookie from secret A: %q", cc.cookie)
	}
	if v := d.metric(`gslb_xdp_packets_total{action="pass_cookie"}`); v < 1 {
		t.Fatalf("the kernel did not prove a cookie made with the current secret: pass_cookie %v", v)
	}
	d.stop(5 * time.Second)

	for _, tc := range []struct {
		name, dns string
		proven    bool
	}{
		{"rotated, previous secret kept", "dns: {cookie_secret: " + b + ", cookie_secret_previous: " + a + "}\n", true},
		{"rotated, previous secret dropped", "dns: {cookie_secret: " + b + "}\n", false},
	} {
		d := env.start(t, base+tc.dns+xdp)
		held := cc.cookie // what the resolver sends: the cookie from secret A
		if err := cc.query(d.DNS); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		cc.cookie = held // the next case also starts from the A cookie
		got := d.metric(`gslb_xdp_packets_total{action="pass_cookie"}`)
		unproven := d.metric(`gslb_xdp_packets_total{action="pass"}`)
		t.Logf("%s: pass_cookie %v, pass (unproven) %v", tc.name, got, unproven)
		if tc.proven && (got != 1 || unproven != 0) {
			t.Fatalf("%s: the kernel did not accept the old cookie (pass_cookie %v, unproven %v)", tc.name, got, unproven)
		}
		if !tc.proven && (got != 0 || unproven != 1) {
			t.Fatalf("%s: the kernel accepted a cookie of a secret it no longer holds (pass_cookie %v, unproven %v)", tc.name, got, unproven)
		}
		d.stop(5 * time.Second)
	}
}
