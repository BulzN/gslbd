package anycast

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

func routes(t *testing.T, family string, table string) string {
	t.Helper()
	out, err := exec.Command("ip", family, "route", "show", "table", table).CombinedOutput()
	if strings.Contains(string(out), "table does not exist") {
		return "" // no route was ever put there
	}
	if err != nil {
		t.Fatalf("ip route: %v %s", err, out)
	}
	return string(out)
}

// TestTUNRoutes needs CAP_NET_ADMIN and /dev/net/tun (make chaos).
func TestTUNRoutes(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.53/32"), netip.MustParsePrefix("2001:db8::53/128")}
	a, err := OpenTUN(4242, prefixes)
	if err != nil {
		t.Skipf("no TUN (needs CAP_NET_ADMIN and /dev/net/tun; run: make chaos): %v", err)
	}
	defer a.Close()
	has := func(dev string) (v4, v6 bool) {
		return strings.Contains(routes(t, "-4", "4242"), "192.0.2.53 dev "+dev),
			strings.Contains(routes(t, "-6", "4242"), "2001:db8::53 dev "+dev)
	}
	if v4, v6 := has(a.Name()); v4 || v6 {
		t.Fatal("routes before Announce")
	}
	for range 2 { // idempotent
		if err := a.Announce(); err != nil {
			t.Fatal(err)
		}
	}
	if v4, v6 := has(a.Name()); !v4 || !v6 {
		t.Fatalf("after Announce: v4 %v v6 %v\n%s%s", v4, v6, routes(t, "-4", "4242"), routes(t, "-6", "4242"))
	}
	for range 2 {
		if err := a.Withdraw(); err != nil {
			t.Fatal(err)
		}
	}
	if v4, v6 := has(a.Name()); v4 || v6 {
		t.Fatal("routes after Withdraw")
	}

	// Two processes during an upgrade: both announce, and closing one (its
	// device vanishes, as on any exit) leaves the other's routes in place.
	b, err := OpenTUN(4242, prefixes)
	if err != nil {
		t.Fatal(err)
	}
	if b.Name() == a.Name() {
		t.Fatalf("two devices named %s", a.Name())
	}
	if err := a.Announce(); err != nil {
		t.Fatal(err)
	}
	if err := b.Announce(); err != nil {
		t.Fatal(err)
	}
	if v4, v6 := has(b.Name()); !v4 || !v6 {
		t.Fatalf("second device's routes missing:\n%s%s", routes(t, "-4", "4242"), routes(t, "-6", "4242"))
	}
	_ = a.file.Close() // no Withdraw: the kernel must clean up
	if v4, v6 := has(a.Name()); v4 || v6 {
		t.Fatal("a closed device's routes survived it")
	}
	if v4, v6 := has(b.Name()); !v4 || !v6 {
		t.Fatal("closing one device took the other's routes")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(routes(t, "-4", "4242"), "192.0.2.53") {
		t.Fatal("routes left after both closed")
	}
}
