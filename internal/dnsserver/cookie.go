package dnsserver

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// DNS Cookies (RFC 7873) with the interoperable server cookie of RFC 9018:
//
//	server cookie = Version(1) | Reserved(3) | Timestamp(4) | Hash(8)
//	Hash = SipHash-2-4(Client Cookie | Version | Reserved | Timestamp |
//	                   Client IP (4 or 16 octets), Server Secret)
//
// Every anycast instance configured with the same secret accepts the
// others' cookies. The server never enforces cookies (no BADCOOKIE): a
// client without a valid one is answered normally with a fresh cookie.
const (
	cookieVersion   = 1
	clientCookieLen = 8
	serverCookieLen = 16
	cookieMaxAge    = 3600 // RFC 9018 4.3: older server cookies are invalid
	cookieMaxAhead  = 300  // ... as are those from more than 5 minutes ahead
	cookieRefresh   = 1800 // ... and past half an hour a new one is issued
)

// serverCookie computes the RFC 9018 server cookie into dst.
func serverCookie(dst *[serverCookieLen]byte, secret *[16]byte, client []byte, ip netip.Addr, ts uint32) {
	dst[0] = cookieVersion
	dst[1], dst[2], dst[3] = 0, 0, 0
	binary.BigEndian.PutUint32(dst[4:], ts)
	binary.LittleEndian.PutUint64(dst[8:], cookieHash(secret, client, dst[:8], ip))
}

// cookieHash is RFC 9018 4.4: SipHash-2-4 over Client Cookie | Version |
// Reserved | Timestamp | Client-IP (20 or 32 bytes). head is the server
// cookie's first 8 bytes as received: Reserved is hashed, not checked
// (RFC 9018 4.2). The 64-bit result is stored little-endian, the order of
// the SipHash reference code, which the appendix A vectors confirm.
func cookieHash(secret *[16]byte, client, head []byte, ip netip.Addr) uint64 {
	var in [clientCookieLen + 8 + 16]byte
	n := copy(in[:], client)
	n += copy(in[n:], head[:8])
	if ip.Is4() {
		a := ip.As4()
		n += copy(in[n:], a[:])
	} else {
		a := ip.As16()
		n += copy(in[n:], a[:])
	}
	return siphash24(secret, in[:n])
}

// validCookieAny accepts the current secret or, during a rollover, the
// previous one (RFC 9018 §5). A cookie that matches only the previous
// secret is valid and is renewed, so the client leaves holding a cookie
// made with the current secret. New cookies are never minted with prev.
func validCookieAny(cur, prev *[16]byte, hasPrev bool, client, server []byte, ip netip.Addr, now uint32) (valid, renew bool) {
	if ok, renew := validCookie(cur, client, server, ip, now); ok {
		return true, renew
	}
	if !hasPrev {
		return false, true
	}
	if ok, _ := validCookie(prev, client, server, ip, now); ok {
		return true, true
	}
	return false, true
}

// validCookie reports whether the server cookie in the query was issued by
// us (or a peer with the same secret) for this client and is still fresh,
// and whether it should be renewed.
func validCookie(secret *[16]byte, client, server []byte, ip netip.Addr, now uint32) (valid, renew bool) {
	if len(server) != serverCookieLen || server[0] != cookieVersion {
		return false, true // another implementation's cookie: issue ours
	}
	age := int32(now - binary.BigEndian.Uint32(server[4:])) // RFC 1982 serial arithmetic
	if age > cookieMaxAge || age < -cookieMaxAhead {
		return false, true
	}
	if binary.LittleEndian.Uint64(server[8:]) != cookieHash(secret, client, server, ip) {
		return false, true
	}
	return true, age > cookieRefresh
}

// siphash24 is SipHash-2-4 (Aumasson & Bernstein) with a 128-bit key,
// little-endian as specified. No allocation.
func siphash24(key *[16]byte, msg []byte) uint64 {
	k0 := binary.LittleEndian.Uint64(key[0:])
	k1 := binary.LittleEndian.Uint64(key[8:])
	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573
	round := func() {
		v0 += v1
		v1 = bits.RotateLeft64(v1, 13)
		v1 ^= v0
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v3
		v3 = bits.RotateLeft64(v3, 16)
		v3 ^= v2
		v0 += v3
		v3 = bits.RotateLeft64(v3, 21)
		v3 ^= v0
		v2 += v1
		v1 = bits.RotateLeft64(v1, 17)
		v1 ^= v2
		v2 = bits.RotateLeft64(v2, 32)
	}
	n := len(msg)
	for len(msg) >= 8 {
		m := binary.LittleEndian.Uint64(msg)
		v3 ^= m
		round()
		round()
		v0 ^= m
		msg = msg[8:]
	}
	var last [8]byte
	copy(last[:], msg)
	last[7] = byte(n)
	m := binary.LittleEndian.Uint64(last[:])
	v3 ^= m
	round()
	round()
	v0 ^= m
	v2 ^= 0xff
	round()
	round()
	round()
	round()
	return v0 ^ v1 ^ v2 ^ v3
}
