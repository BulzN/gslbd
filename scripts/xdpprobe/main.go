// Command xdpprobe sends DNS queries to a remote gslbd for the remote XDP
// test (scripts/xdp-remote.sh): plain queries, queries that learn and
// return a DNS server cookie (RFC 7873), or a paced flood from one socket.
// Standard library only, so it builds anywhere.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	addr := flag.String("addr", "", "gslbd host:port")
	mode := flag.String("mode", "plain", "plain, cookie or flood")
	name := flag.String("name", "app.gslb.test", "query name")
	n := flag.Int("n", 20, "queries (plain, cookie)")
	rate := flag.Int("rate", 1000, "packets per second (flood)")
	dur := flag.Duration("dur", 5*time.Second, "duration (flood)")
	flag.Parse()
	c, err := new(net.Dialer).DialContext(context.Background(), "udp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = c.Close() }()
	switch *mode {
	case "flood":
		q := query(*name, nil)
		// Each tick sends what is due by now. One packet per tick falls short
		// of the rate, because an idle Linux host wakes a sleeper about once
		// per millisecond, however short the tick.
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		sent := 0
		for start := time.Now(); time.Since(start) < *dur; {
			<-tick.C
			for due := int(min(time.Since(start), *dur).Seconds() * float64(*rate)); sent < due; sent++ {
				_, _ = c.Write(q)
			}
		}
		fmt.Printf("flood: sent %d\n", sent)
	case "plain", "cookie":
		var ck []byte
		if *mode == "cookie" {
			ck = make([]byte, 8)
			_, _ = rand.Read(ck)
		}
		ok, proven, buf := 0, 0, make([]byte, 1500)
		for range *n {
			if len(ck) == 24 {
				proven++
			}
			_, _ = c.Write(query(*name, ck))
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			m, err := c.Read(buf)
			if err != nil || m < 12 || buf[3]&0x0f != 0 || binary.BigEndian.Uint16(buf[6:]) == 0 {
				continue
			}
			ok++
			if s := serverCookie(buf[:m]); s != nil && ck != nil {
				ck = append(ck[:8], s...)
			}
			time.Sleep(50 * time.Millisecond)
		}
		fmt.Printf("%s: %d/%d answered, %d sent with a server cookie\n", *mode, ok, *n, proven)
	}
}

// query packs an A query with EDNS (1232) and, if cookie is set, a COOKIE
// option.
func query(name string, cookie []byte) []byte {
	var id [2]byte
	_, _ = rand.Read(id[:])
	m := []byte{id[0], id[1], 0, 0, 0, 1, 0, 0, 0, 0, 0, 1}
	for len(name) > 0 {
		i := 0
		for i < len(name) && name[i] != '.' {
			i++
		}
		m = append(m, byte(i))
		m = append(m, name[:i]...)
		if i < len(name) {
			i++
		}
		name = name[i:]
	}
	m = append(m, 0, 0, 1, 0, 1, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0)
	if cookie == nil {
		return append(m, 0, 0)
	}
	m = binary.BigEndian.AppendUint16(m, uint16(4+len(cookie))) //nolint:gosec // <= 28
	m = append(m, 0, 10)
	m = binary.BigEndian.AppendUint16(m, uint16(len(cookie))) //nolint:gosec // <= 24
	return append(m, cookie...)
}

// serverCookie returns the 16-byte server cookie in a response, or nil. It
// assumes the OPT record is last, as gslbd writes it.
func serverCookie(m []byte) []byte {
	for i := len(m) - 28; i >= 12; i-- {
		if m[i] == 0 && m[i+1] == 10 && m[i+2] == 0 && m[i+3] == 24 {
			return append([]byte(nil), m[i+12:i+28]...)
		}
	}
	return nil
}
