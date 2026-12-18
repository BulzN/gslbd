#!/usr/bin/env python3
"""Packet corpus for the XDP pre-filter, one JSON object per line.

The packets are built with scapy. The verdicts are written here, by hand, from
the contract in docs/xdp.md and from the RFCs, and not read from filter.c. The
Go test (corpus_linux_test.go) runs every packet through BPF_PROG_TEST_RUN and
compares. The corpus has no randomness except a fixed seed, so two runs write
the same bytes.

Each line is a case:

  name, group  what it is
  mode         "l2" (a frame, as an Ethernet NIC delivers it) or
               "l3" (an IP packet, as a tunnel device delivers it)
  profile      which filter configuration it runs against, see PROFILES
  hex          the packet
  verdict      "pass" or "drop"
  stat         the one counter that must move: pass, pass_cookie, drop_invalid,
               exempt, drop_rate, drop_unverified, or none
  repeat       how many times to send it (1 unless it is a flood)
  total        for a flood: the verdicts and the counters of the whole run

The first line is the metadata: the clock, the secrets and the profiles.

Usage: corpus.py > corpus.jsonl
Exit status 3 when scapy is missing, so a test can skip with a clear reason.
"""
import json
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from scapy.contrib.wireguard import (
        Wireguard,
        WireguardCookieReply,
        WireguardInitiation,
        WireguardResponse,
        WireguardTransport,
    )
    from scapy.layers.inet import GRE, ICMP, IP, TCP, UDP, IPOption_NOP
    from scapy.layers.inet6 import (
        ICMPv6EchoRequest,
        ICMPv6ND_NS,
        IPv6,
        IPv6ExtHdrDestOpt,
        IPv6ExtHdrFragment,
        IPv6ExtHdrHopByHop,
        IPv6ExtHdrRouting,
    )
    from scapy.layers.l2 import ARP, Dot1AD, Dot1Q, Ether
    from scapy.layers.vxlan import VXLAN
    from scapy.packet import Padding, Raw
    import scapy
    from xdppkt import CC, opt_rr, q_header, query, server_cookie, wire_name
except ImportError as e:  # the Go test turns this into a skip
    sys.stderr.write("scapy is not available: %s\n" % e)
    sys.exit(3)

NOW = 1700000000  # the filter's wall clock in the test
SECRET = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
PREV = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")
OTHER = bytes.fromhex("ffffffffffffffffffffffffffffffff")

CLIENT4 = "198.51.100.100"
CLIENT4B = "203.0.113.7"
SERVER4 = "192.0.2.53"
CLIENT6 = "2001:db8:220:1:59de:d0f4:8769:82b8"
SERVER6 = "2001:db8::53"
EXEMPT4 = "198.51.100.0/24"  # CLIENT4 is inside it
EXEMPT6 = "2001:db8:e::/48"
EXEMPT_CLIENT4 = "198.51.100.9"
EXEMPT_CLIENT6 = "2001:db8:e::9"
# The exempt profile exempts these. CLIENT4 is NOT in 198.51.100.0/24 for the
# other profiles, they have no exempt list.

# The cookie and DNS building blocks are in xdppkt.py.

def with_cookie(src, ts=NOW - 5, secret=SECRET, client=CC, version=1, others=()):
    """The bytes of a query carrying a server cookie made for src."""
    sc = server_cookie(secret, client, ts, src, version=version)
    return bytes(query(options=list(others) + [(10, client + sc)]))


def client_only():
    return bytes(query(options=[(10, CC)]))


def raw_dns(name_wire, src, ts=NOW - 5, options_before=(), qd=1, an=0, ar=1, trailer=b"", cookie=True, extra_rr=b"", rtype=41):
    """A query as a resolver sends it, made by hand for shapes scapy would not build."""
    sc = server_cookie(SECRET, CC, ts, src)
    opts = list(options_before) + ([(10, CC + sc)] if cookie else [])
    return q_header(qd=qd, an=an, ar=ar) + name_wire + struct.pack(">HH", 1, 1) + extra_rr + opt_rr(opts, rtype) + trailer


# ------------------------------------------------------------- the cases

PROFILES = {
    # Every packet from a distinct network would pass the budget: it is high,
    # so only the verdict of the packet itself shows.
    "plain": {"cookies": True, "qps": 1e6, "ports": [53]},
    "prev": {"cookies": True, "qps": 1e6, "ports": [53], "prev": True},
    "exempt": {"cookies": True, "qps": 1e6, "ports": [53], "exempt": [EXEMPT4, EXEMPT6]},
    "twoports": {"cookies": True, "qps": 1e6, "ports": [53, 5353]},
    # 10 queries a second with one second of burst: 11 in an instant.
    "flood": {"cookies": True, "qps": 10, "ports": [53]},
}

cases = []


def emit(group, name, mode, data, verdict, stat, profile="plain", repeat=1, total=None, note=""):
    c = {
        "group": group,
        "name": name,
        "mode": mode,
        "profile": profile,
        "hex": bytes(data).hex(),
        "verdict": verdict,
        "stat": stat,
        "repeat": repeat,
    }
    if total:
        c["total"] = total
    if note:
        c["note"] = note
    cases.append(c)


def both(group, name, ip, verdict, stat, **kw):
    """An IP packet as an Ethernet NIC delivers it (with a frame) and as a
    tunnel device delivers it (without)."""
    ether = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    emit(group, name, "l2", ether / ip, verdict, stat, **kw)
    emit(group, name, "l3", ip, verdict, stat, **kw)


def v4(payload, src=CLIENT4, dst=SERVER4, dport=53, sport=40000, **ipkw):
    return IP(src=src, dst=dst, **ipkw) / UDP(sport=sport, dport=dport) / Raw(payload)


def v6(payload, src=CLIENT6, dst=SERVER6, dport=53, sport=40000, **kw):
    return IPv6(src=src, dst=dst, **kw) / UDP(sport=sport, dport=dport) / Raw(payload)


PLAIN = bytes(query())

# ---- DNS content, IPv4 and IPv6, both link modes --------------------------

for fam, mk, cl, other_cl in (("v4", v4, CLIENT4, CLIENT4B), ("v6", v6, CLIENT6, "2001:db8:220:2::77")):
    g = "dns-" + fam
    both(g, "query without EDNS", mk(PLAIN), "pass", "pass")
    both(g, "EDNS without a cookie", mk(bytes(query(options=[]))), "pass", "pass")
    both(g, "client cookie only (RFC 7873)", mk(client_only()), "pass", "pass")
    both(g, "valid server cookie (RFC 9018)", mk(with_cookie(cl)), "pass", "pass_cookie")
    both(g, "server cookie with a flipped MAC bit", mk(with_cookie(cl)[:-1] + bytes([with_cookie(cl)[-1] ^ 1])), "pass", "pass")
    both(g, "server cookie made with another secret", mk(with_cookie(cl, secret=OTHER)), "pass", "pass")
    both(g, "server cookie of another client address", mk(with_cookie(other_cl)), "pass", "pass", note="a stolen cookie is no proof for this source")
    both(g, "server cookie version 2", mk(with_cookie(cl, version=2)), "pass", "pass", note="only version 1 is defined")
    both(g, "server cookie 3500 s old", mk(with_cookie(cl, ts=NOW - 3500)), "pass", "pass_cookie", note="RFC 9018 4.3: up to one hour")
    both(g, "server cookie 3700 s old", mk(with_cookie(cl, ts=NOW - 3700)), "pass", "pass")
    both(g, "server cookie 200 s in the future", mk(with_cookie(cl, ts=NOW + 200)), "pass", "pass_cookie", note="RFC 9018 4.3: up to five minutes ahead")
    both(g, "server cookie 400 s in the future", mk(with_cookie(cl, ts=NOW + 400)), "pass", "pass")
    both(g, "server cookie after two other options", mk(with_cookie(cl, others=[(3, b""), (12, b"\0" * 8)])), "pass", "pass_cookie")
    both(g, "cookie option of 7 bytes", mk(bytes(query(options=[(10, CC[:7])]))), "pass", "pass")
    both(g, "cookie option of 33 bytes", mk(bytes(query(options=[(10, CC + b"\1" * 25)]))), "pass", "pass")
    both(g, "server cookie in a response (QR set)", mk(bytes(query(options=[(10, CC + server_cookie(SECRET, CC, NOW - 5, cl))], qr=1))), "drop", "drop_invalid")
    both(g, "plain response (QR set)", mk(bytes(query(qr=1))), "drop", "drop_invalid")
    both(g, "opcode NOTIFY", mk(bytes(query(opcode=4))), "pass", "pass")
    both(g, "opcode UPDATE", mk(bytes(query(opcode=5))), "pass", "pass")
    both(g, "previous secret, filter without one", mk(with_cookie(cl, secret=PREV)), "pass", "pass")
    both(g, "previous secret, filter with one", mk(with_cookie(cl, secret=PREV)), "pass", "pass_cookie", profile="prev")
    both(g, "current secret, filter with a previous one too", mk(with_cookie(cl)), "pass", "pass_cookie", profile="prev")
    both(g, "unknown secret, filter with a previous one too", mk(with_cookie(cl, secret=OTHER)), "pass", "pass", profile="prev")

# The structure the cookie lives in. A cookie is proof only inside a query
# shaped as every resolver sends it.
nm = wire_name([b"example", b"com"])
both("dns-shape", "OPT after another additional record",
     v4(q_header(ar=2) + nm + struct.pack(">HH", 1, 1) + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 4) + b"\1\1\1\1" + opt_rr([(10, CC + server_cookie(SECRET, CC, NOW - 5, CLIENT4))])),
     "pass", "pass", note="the OPT record must be the first additional record")
both("dns-shape", "QDCOUNT 2", v4(raw_dns(nm, CLIENT4, qd=2)), "pass", "pass")
both("dns-shape", "ANCOUNT 1", v4(raw_dns(nm, CLIENT4, an=1)), "pass", "pass")
both("dns-shape", "ARCOUNT 0 with a trailing OPT", v4(raw_dns(nm, CLIENT4, ar=0)), "pass", "pass")
both("dns-shape", "compressed question name", v4(raw_dns(b"\xc0\x0c", CLIENT4)), "pass", "pass")
both("dns-shape", "label of 64 bytes", v4(raw_dns(bytes([64]) + b"a" * 64 + b"\0", CLIENT4)), "pass", "pass")
both("dns-shape", "root name with a cookie", v4(raw_dns(b"\0", CLIENT4)), "pass", "pass_cookie")
both("dns-shape", "cookie as the ninth option", v4(raw_dns(nm, CLIENT4, options_before=[(3, b"")] * 8)), "pass", "pass",
     note="the filter reads at most eight options")
both("dns-shape", "cookie as the eighth option", v4(raw_dns(nm, CLIENT4, options_before=[(3, b"")] * 7)), "pass", "pass_cookie")
both("dns-shape", "additional record of type 42, not OPT", v4(raw_dns(nm, CLIENT4, rtype=42)), "pass", "pass")

# Names. The wire form is at most 255 octets (RFC 1035 2.3.4).
for total, verdict_stat in ((255, "pass_cookie"), (256, "pass"), (300, "pass")):
    # labels of 63 bytes and a last one that makes the wire length total
    rest = total - 1  # root byte
    labels = []
    while rest > 64:
        labels.append(b"a" * 63)
        rest -= 64
    labels.append(b"b" * (rest - 1))
    name = wire_name(labels)
    assert len(name) == total, (total, len(name))
    both("dns-names", "question name of %d octets with a valid cookie" % total, v4(raw_dns(name, CLIENT4)), "pass", verdict_stat)
# ---- lengths and checksums that lie ---------------------------------------

for fam, mk, cl in (("v4", v4, CLIENT4), ("v6", v6, CLIENT6)):
    g = "length-" + fam

    def udp_len(n, payload=PLAIN, mk=mk):
        p = mk(payload)
        p[UDP].len = n
        return p

    both(g, "UDP length 0", udp_len(0), "drop", "drop_invalid", note="below the 8 byte UDP header")
    both(g, "UDP length 8, no DNS bytes", udp_len(8, b""), "drop", "drop_invalid")
    both(g, "UDP length 19, 11 byte payload", udp_len(19, b"x" * 11), "drop", "drop_invalid")
    both(g, "UDP length 19 over a full query", udp_len(19), "drop", "drop_invalid", note="the UDP length decides, not the bytes that follow")
    both(g, "UDP length 20, 12 byte header", udp_len(20, bytes(12)), "pass", "pass")
    both(g, "UDP length 20 over a full query", udp_len(20), "pass", "pass")
    both(g, "UDP length 65535 over a small packet", udp_len(65535), "pass", "pass", note="the kernel drops it later, the filter only reads the length")

p = v4(PLAIN)
p[UDP].chksum = 0xBAAD
both("length-v4", "bad UDP checksum", p, "pass", "pass", note="checksums are the stack's job")
p = v4(PLAIN)
p[UDP].chksum = 0
both("length-v4", "zero UDP checksum", p, "pass", "pass")
both("length-v4", "IP total length too small", v4(PLAIN, len=21), "pass", "pass")
both("length-v4", "IP total length too large", v4(PLAIN, len=9000), "pass", "pass")
both("length-v6", "IPv6 payload length too small", v6(PLAIN, plen=4), "pass", "pass")
both("length-v6", "IPv6 payload length too large", v6(PLAIN, plen=60000), "pass", "pass")
both("length-v4", "short payload, padded to 60 bytes", v4(b"x" * 5) / Padding(bytes(60)), "drop", "drop_invalid", note="a runt must not hide behind the padding")
both("length-v4", "DF flag set", v4(PLAIN, flags="DF"), "pass", "pass")
both("length-v4", "reserved bit set (RFC 3514)", v4(PLAIN, flags="evil"), "pass", "pass")
both("length-v4", "TTL 1", v4(PLAIN, ttl=1), "pass", "pass")

# Truncated packets. The buffer ends inside the headers. An L2 frame must have
# the Ethernet header, BPF_PROG_TEST_RUN refuses less than 14 bytes.
full4 = bytes(IP(src=CLIENT4, dst=SERVER4) / UDP(sport=40000, dport=53) / Raw(PLAIN))
full6 = bytes(IPv6(src=CLIENT6, dst=SERVER6) / UDP(sport=40000, dport=53) / Raw(PLAIN))
eth = bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02"))
for fam, full, hdr in (("v4", full4, 20), ("v6", full6, 40)):
    for cut, what, verdict, stat, note in (
        (hdr - 5, "inside the IP header", "pass", "none", ""),
        (hdr + 3, "inside the UDP header", "pass", "none", ""),
        (hdr + 8, "right after the UDP header", "pass", "pass", "the UDP length claims a DNS header the buffer lacks: unproven, not dropped (docs/xdp.md 4.1)"),
        (hdr + 8 + 2, "inside the DNS header", "pass", "pass", ""),
        (hdr + 8 + 12, "after the DNS header", "pass", "pass", ""),
    ):
        # BPF_PROG_TEST_RUN takes no packet under 14 bytes
        if cut >= 14:
            emit("truncated-" + fam, what, "l3", full[:cut], verdict, stat, note=note)
        emit("truncated-" + fam, what, "l2", eth[:12] + (b"\x08\x00" if fam == "v4" else b"\x86\xdd") + full[:cut], verdict, stat, note=note)

# ---- IPv4 only: options, fragments ------------------------------------------

both("ipv4-options", "IHL 6, four NOP options", v4(PLAIN, options=[IPOption_NOP()] * 4), "pass", "pass")
both("ipv4-options", "IHL 15, forty bytes of options", v4(PLAIN, options=[IPOption_NOP()] * 40), "pass", "pass")
both("ipv4-options", "IHL 6 with a valid cookie", v4(with_cookie(CLIENT4), options=[IPOption_NOP()] * 4), "pass", "pass_cookie")
both("ipv4-options", "IHL 6, response", v4(bytes(query(qr=1)), options=[IPOption_NOP()] * 4), "drop", "drop_invalid")
bad = bytearray(bytes(v4(PLAIN)))
bad[0] = 0x44  # IHL 4: shorter than any IPv4 header
emit("ipv4-options", "IHL 4 (invalid)", "l3", bytes(bad), "pass", "none")
emit("ipv4-options", "IHL 4 (invalid)", "l2", bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")) + bytes(bad), "pass", "none")
big = bytearray(bytes(v4(PLAIN)))
big[0] = 0x4F  # IHL 15 but no options follow: the UDP header is beyond the buffer
emit("ipv4-options", "IHL 15 with the options missing", "l3", bytes(big), "pass", "none")

# Fragments. The stack reassembles them, so the filter leaves them alone,
# including the first one, whose UDP header is whole.
dns4 = v4(PLAIN)
first = IP(src=CLIENT4, dst=SERVER4, flags="MF", frag=0, id=7, proto=17) / bytes(UDP(sport=40000, dport=53, len=8 + 1400)) / Raw(PLAIN)
both("ipv4-fragments", "first fragment of a query", first, "pass", "none", note="listed as a limit in docs/xdp.md")
both("ipv4-fragments", "middle fragment", IP(src=CLIENT4, dst=SERVER4, flags="MF", frag=185, id=7, proto=17) / Raw(b"x" * 64), "pass", "none")
both("ipv4-fragments", "last fragment", IP(src=CLIENT4, dst=SERVER4, flags=0, frag=370, id=7, proto=17) / Raw(b"x" * 64), "pass", "none")
both("ipv4-fragments", "fragment offset only, no MF", IP(src=CLIENT4, dst=SERVER4, frag=1, id=7, proto=17) / bytes(UDP(sport=40000, dport=53)) / Raw(PLAIN), "pass", "none")
first_resp = IP(src=CLIENT4, dst=SERVER4, flags="MF", frag=0, id=8, proto=17) / bytes(UDP(sport=40000, dport=53, len=8 + 1400)) / Raw(bytes(query(qr=1)))
both("ipv4-fragments", "first fragment of a response", first_resp, "pass", "none", note="a reflection response split in fragments is not seen by the filter")

# ---- IPv6 extension headers ----------------------------------------------
# The filter does not walk them: the stack parses them. This is a limit, and
# the cases state it, so a change that starts to walk them shows up here.

hbh = IPv6ExtHdrHopByHop()
both("ipv6-extension", "hop-by-hop header, then UDP", IPv6(src=CLIENT6, dst=SERVER6) / hbh / UDP(sport=40000, dport=53) / Raw(PLAIN), "pass", "none")
both("ipv6-extension", "destination options, then UDP", IPv6(src=CLIENT6, dst=SERVER6) / IPv6ExtHdrDestOpt() / UDP(sport=40000, dport=53) / Raw(PLAIN), "pass", "none")
both("ipv6-extension", "routing header (type 2), then UDP", IPv6(src=CLIENT6, dst=SERVER6) / IPv6ExtHdrRouting(type=2, addresses=[SERVER6]) / UDP(sport=40000, dport=53) / Raw(PLAIN), "pass", "none")
both("ipv6-extension", "atomic fragment header, then UDP", IPv6(src=CLIENT6, dst=SERVER6) / IPv6ExtHdrFragment(offset=0, m=0, id=9) / UDP(sport=40000, dport=53) / Raw(PLAIN), "pass", "none")
both("ipv6-extension", "first fragment", IPv6(src=CLIENT6, dst=SERVER6) / IPv6ExtHdrFragment(offset=0, m=1, id=9) / UDP(sport=40000, dport=53, len=1400) / Raw(PLAIN), "pass", "none")
both("ipv6-extension", "two extension headers, response", IPv6(src=CLIENT6, dst=SERVER6) / hbh / IPv6ExtHdrDestOpt() / UDP(sport=40000, dport=53) / Raw(bytes(query(qr=1))), "pass", "none",
     note="a response behind a header is not dropped here")

# ---- other protocols and ports ----------------------------------------------

for fam, ip in (("v4", lambda: IP(src=CLIENT4, dst=SERVER4)), ("v6", lambda: IPv6(src=CLIENT6, dst=SERVER6))):
    g = "other-" + fam
    both(g, "TCP to port 53", ip() / TCP(sport=40000, dport=53, flags="S"), "pass", "none", note="DNS over TCP is the stack's")
    both(g, "UDP to port 5353", ip() / UDP(sport=40000, dport=5353) / Raw(PLAIN), "pass", "none")
    both(g, "UDP to port 853", ip() / UDP(sport=40000, dport=853) / Raw(PLAIN), "pass", "none")
    both(g, "UDP from port 53 to a high port", ip() / UDP(sport=53, dport=40000) / Raw(bytes(query(qr=1))), "pass", "none", note="a reply leaving the server's port is not a query to it")
    both(g, "UDP to port 5353, filter on 53 and 5353", ip() / UDP(sport=40000, dport=5353) / Raw(PLAIN), "pass", "pass", profile="twoports")
    both(g, "UDP to port 5353, response, filter on 53 and 5353", ip() / UDP(sport=40000, dport=5353) / Raw(bytes(query(qr=1))), "drop", "drop_invalid", profile="twoports")
    both(g, "UDP to port 853, filter on 53 and 5353", ip() / UDP(sport=40000, dport=853) / Raw(PLAIN), "pass", "none", profile="twoports")
both("other-v4", "UDP-Lite to port 53", IP(src=CLIENT4, dst=SERVER4, proto=136) / Raw(bytes(8) + PLAIN), "pass", "none")
both("other-v4", "ICMP echo", IP(src=CLIENT4, dst=SERVER4) / ICMP(), "pass", "none")
both("other-v4", "ICMP port unreachable quoting a DNS query", IP(src=CLIENT4, dst=SERVER4) / ICMP(type=3, code=3) / bytes(IP(src=SERVER4, dst=CLIENT4) / UDP(sport=53, dport=40000)), "pass", "none")
both("other-v6", "ICMPv6 echo request", IPv6(src=CLIENT6, dst=SERVER6) / ICMPv6EchoRequest(), "pass", "none")
both("other-v6", "ICMPv6 neighbour solicitation", IPv6(src=CLIENT6, dst="ff02::1:ff00:53", hlim=255) / ICMPv6ND_NS(tgt=SERVER6), "pass", "none")
both("other-v6", "no next header", IPv6(src=CLIENT6, dst=SERVER6, nh=59), "pass", "none")
emit("other-l2", "ARP request", "l2", Ether(dst="ff:ff:ff:ff:ff:ff", src="02:00:00:00:00:01") / ARP(hwsrc="02:00:00:00:00:01", psrc=CLIENT4, hwdst="00:00:00:00:00:00", pdst=SERVER4), "pass", "none")
emit("other-l2", "LLDP ethertype", "l2", Ether(dst="01:80:c2:00:00:0e", src="02:00:00:00:00:01", type=0x88CC) / Raw(bytes(40)), "pass", "none")
emit("other-l2", "unknown ethertype 0x1234", "l2", Ether(dst="02:00:00:00:00:02", src="02:00:00:00:00:01", type=0x1234) / Raw(PLAIN), "pass", "none")

# ---- link layers -------------------------------------------------------------

e = lambda t=None: Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")  # noqa: E731
for fam, mk, cl in (("v4", v4, CLIENT4), ("v6", v6, CLIENT6)):
    g = "vlan-" + fam
    emit(g, "802.1Q tag", "l2", e() / Dot1Q(vlan=100) / mk(PLAIN), "pass", "pass")
    emit(g, "802.1Q tag, valid cookie", "l2", e() / Dot1Q(vlan=100) / mk(with_cookie(cl)), "pass", "pass_cookie")
    emit(g, "802.1Q tag, response", "l2", e() / Dot1Q(vlan=100) / mk(bytes(query(qr=1))), "drop", "drop_invalid")
    emit(g, "802.1ad over 802.1Q (QinQ)", "l2", e() / Dot1AD(vlan=200) / Dot1Q(vlan=100) / mk(PLAIN), "pass", "pass")
    emit(g, "802.1ad over 802.1Q, valid cookie", "l2", e() / Dot1AD(vlan=200) / Dot1Q(vlan=100) / mk(with_cookie(cl)), "pass", "pass_cookie")
    emit(g, "two 802.1Q tags", "l2", e() / Dot1Q(vlan=200) / Dot1Q(vlan=100) / mk(PLAIN), "pass", "pass")
    emit(g, "three tags", "l2", e() / Dot1AD(vlan=300) / Dot1Q(vlan=200) / Dot1Q(vlan=100) / mk(PLAIN), "pass", "none", note="the filter skips at most two tags")
    emit(g, "tag, not DNS", "l2", e() / Dot1Q(vlan=100) / mk(PLAIN, dport=5353), "pass", "none")
emit("vlan-v4", "truncated inside the tag", "l2", bytes(e() / Dot1Q(vlan=100) / v4(PLAIN))[:16], "pass", "none")
emit("vlan-v4", "VLAN with exempt source", "l2", e() / Dot1Q(vlan=100) / v4(PLAIN, src=EXEMPT_CLIENT4), "pass", "exempt", profile="exempt")

# L3 only: the first four bits say what follows.
good = bytes(v4(PLAIN))
for ver in (0, 1, 3, 5, 7, 9, 15):
    emit("l3-version", "version %d" % ver, "l3", bytes([ver << 4 | (good[0] & 0xF)]) + good[1:], "pass", "none")
emit("l3-version", "version 4, then a valid cookie", "l3", bytes(v4(with_cookie(CLIENT4))), "pass", "pass_cookie")
emit("l3-version", "version 6, then a valid cookie", "l3", bytes(v6(with_cookie(CLIENT6))), "pass", "pass_cookie")
emit("l3-version", "an Ethernet frame where an IP packet should be", "l3", bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / v4(PLAIN)), "pass", "none", note="the first byte is a MAC address: not IP")

# ---- exempt networks -----------------------------------------------------------

both("exempt", "exempt IPv4 source", v4(PLAIN, src=EXEMPT_CLIENT4), "pass", "exempt", profile="exempt")
both("exempt", "exempt IPv6 source", v6(PLAIN, src=EXEMPT_CLIENT6), "pass", "exempt", profile="exempt")
both("exempt", "exempt source with a valid cookie", v4(with_cookie(EXEMPT_CLIENT4), src=EXEMPT_CLIENT4), "pass", "exempt", profile="exempt", note="exempt is decided before the cookie")
both("exempt", "runt from an exempt source", v4(b"x" * 5, src=EXEMPT_CLIENT4), "drop", "drop_invalid", profile="exempt", note="runts and responses are dropped before the exempt check")
both("exempt", "response from an exempt source", v4(bytes(query(qr=1)), src=EXEMPT_CLIENT4), "drop", "drop_invalid", profile="exempt")
both("exempt", "response from an exempt IPv6 source", v6(bytes(query(qr=1)), src=EXEMPT_CLIENT6), "drop", "drop_invalid", profile="exempt")
both("exempt", "source next to the exempt network", v4(PLAIN, src="198.51.101.9"), "pass", "pass", profile="exempt")
both("exempt", "source next to the exempt IPv6 network", v6(PLAIN, src="2001:db8:f::9"), "pass", "pass", profile="exempt")

# ---- tunnels ---------------------------------------------------------------
# On the Ethernet interface under a tunnel the packet is the outer one: the
# filter does not look inside it, and a DNS flood that rides a tunnel is not
# seen. On the tunnel device the packet is the inner one, and it is policed
# like any other. Both views of each tunnel are cases.

inner4 = v4(with_cookie("10.78.0.2"), src="10.78.0.2", dst="10.78.0.1")
inner4q = v4(PLAIN, src="10.78.0.2", dst="10.78.0.1")
inner6 = v6(with_cookie("fd78::2"), src="fd78::2", dst="fd78::1")
inner6q = v6(PLAIN, src="fd78::2", dst="fd78::1")
ul4 = dict(src="203.0.113.1", dst="203.0.113.2")
ul6 = dict(src="2001:db8:ffff::1", dst="2001:db8:ffff::2")

# Encrypted payloads of WireGuard: fixed pseudo-random bytes.
rng = random.Random(51820)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def wg_initiation():
    return Wireguard() / WireguardInitiation(
        sender_index=0x11223344, unencrypted_ephemeral=rb(32), encrypted_static=rb(48), encrypted_timestamp=rb(28), mac1=rb(16), mac2=bytes(16)
    )


def wg_response():
    return Wireguard() / WireguardResponse(
        sender_index=0x55667788, receiver_index=0x11223344, unencrypted_ephemeral=rb(32), encrypted_nothing=rb(16), mac1=rb(16), mac2=bytes(16)
    )


def wg_cookie_reply():
    return Wireguard() / WireguardCookieReply(receiver_index=0x11223344, nonce=rb(24), encrypted_cookie=rb(32))


def wg_transport(n=64):
    return Wireguard() / WireguardTransport(receiver_index=0x11223344, counter=1, encrypted_encapsulated_packet=rb(n))


wgmsgs = [("handshake initiation", wg_initiation), ("handshake response", wg_response), ("cookie reply", wg_cookie_reply), ("transport data", wg_transport)]
want = {"handshake initiation": 148, "handshake response": 92, "cookie reply": 64}
for nm_, mk in wgmsgs:
    got = len(bytes(mk()))
    if nm_ in want and got != want[nm_]:
        sys.stderr.write("WireGuard %s is %d bytes, the protocol says %d\n" % (nm_, got, want[nm_]))
        sys.exit(1)
    both("wireguard", nm_ + " on UDP 51820", IP(**ul4) / UDP(sport=51820, dport=51820) / mk(), "pass", "none")
    both("wireguard", nm_ + " on UDP 51820, IPv6 underlay", IPv6(**ul6) / UDP(sport=51820, dport=51820) / mk(), "pass", "none")
# People run WireGuard on port 53 to get through firewalls. The filter then
# takes it for DNS. The reserved bytes are zero, so it is not a "response",
# and it is policed like a query.
for nm_, mk in wgmsgs:
    both("wireguard", nm_ + " on UDP 53", IP(**ul4) / UDP(sport=40000, dport=53) / mk(), "pass", "pass", note="a port shared with WireGuard is policed as DNS")

tun_cases = [
    ("ipip", "IPv4 in IPv4", IP(proto=4, **ul4) / inner4, inner4),
    ("sit", "IPv6 in IPv4", IP(proto=41, **ul4) / inner6, inner6),
    ("ip6tnl", "IPv6 in IPv6", IPv6(nh=41, **ul6) / inner6, inner6),
    ("ip6tnl", "IPv4 in IPv6", IPv6(nh=4, **ul6) / inner4, inner4),
    ("gre", "IPv4 in GRE", IP(proto=47, **ul4) / GRE(proto=0x0800) / inner4, inner4),
    ("gre", "IPv6 in GRE", IP(proto=47, **ul4) / GRE(proto=0x86DD) / inner6, inner6),
    ("gre", "IPv4 in GRE with key and checksum", IP(proto=47, **ul4) / GRE(proto=0x0800, chksum_present=1, key_present=1, key=7) / inner4, inner4),
    ("gre", "IPv4 in GRE over IPv6", IPv6(nh=47, **ul6) / GRE(proto=0x0800) / inner4, inner4),
]
for kind, what, outer, inner in tun_cases:
    g = "tunnel-" + kind
    # the NIC under the tunnel
    emit(g, what + ", on the NIC under the tunnel", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / outer, "pass", "none", note="the filter does not look inside a tunnel")
    # the tunnel device itself
    emit(g, what + ", on the tunnel device", "l3", inner, "pass", "pass_cookie")
    emit(g, what + ", plain query, on the tunnel device", "l3", (inner4q if IP in inner else inner6q), "pass", "pass")

vx = lambda inner_pkt: IP(**ul4) / UDP(sport=50000, dport=4789) / VXLAN(vni=42, flags=8) / (Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:0b") / inner_pkt)  # noqa: E731
emit("tunnel-vxlan", "VXLAN on the NIC under the tunnel", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / vx(inner4), "pass", "none")
emit("tunnel-vxlan", "VXLAN, IPv6 inside, on the NIC under the tunnel", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / vx(inner6), "pass", "none")
# a VXLAN device is an Ethernet device: it hands up the inner frame
emit("tunnel-vxlan", "inner frame, on the VXLAN device", "l2", Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:0b") / inner4, "pass", "pass_cookie")
emit("tunnel-vxlan", "inner IPv6 frame, on the VXLAN device", "l2", Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:0b") / inner6, "pass", "pass_cookie")
emit("tunnel-vxlan", "inner response frame, on the VXLAN device", "l2", Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:0b") / v4(bytes(query(qr=1)), src="10.78.0.2", dst="10.78.0.1"), "drop", "drop_invalid")
emit("other-l2", "NAT-T ESP in UDP 4500", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(**ul4) / UDP(sport=4500, dport=4500) / Raw(rb(64)), "pass", "none")

# ---- floods ---------------------------------------------------------------------
# 10 queries a second, one second of burst: 11 packets of an instant flood
# pass, the other 89 are over the budget of the source network (the generic
# cell rate algorithm of ITU-T I.371). A packet the filter does not police
# passes every time and moves no counter.

drop89 = {"pass": 11, "drop": 89, "stats": {"pass": 11, "drop_rate": 89}}
all100 = {"pass": 100, "drop": 0, "stats": {}}
for fam, mk, cl in (("v4", v4, CLIENT4), ("v6", v6, CLIENT6)):
    both("flood-" + fam, "query flood", mk(PLAIN), "pass", "pass", profile="flood", repeat=100, total=drop89)
    both("flood-" + fam, "valid cookie flood meets the network budget", mk(with_cookie(cl)), "pass", "pass_cookie", profile="flood", repeat=100,
         total={"pass": 11, "drop": 89, "stats": {"pass_cookie": 11, "drop_rate": 89}})
both("flood-v4", "same /24, other host, shares the budget", v4(PLAIN, src="198.51.100.200"), "pass", "pass", profile="flood", repeat=100, total=drop89)
both("flood-v4", "IPv4 options flood", v4(PLAIN, options=[IPOption_NOP()] * 4), "pass", "pass", profile="flood", repeat=100, total=drop89)
both("flood-v4", "fragment flood is not policed", first, "pass", "none", profile="flood", repeat=100, total=all100)
both("flood-v6", "extension header flood is not policed", IPv6(src=CLIENT6, dst=SERVER6) / hbh / UDP(sport=40000, dport=53) / Raw(PLAIN), "pass", "none", profile="flood", repeat=100, total=all100)
both("flood-v4", "WireGuard transport flood on 51820 is not policed", IP(**ul4) / UDP(sport=51820, dport=51820) / wg_transport(), "pass", "none", profile="flood", repeat=100, total=all100)
both("flood-v4", "WireGuard flood on 53 is policed as DNS", IP(**ul4) / UDP(sport=40000, dport=53) / wg_initiation(), "pass", "pass", profile="flood", repeat=100, total=drop89)
emit("flood-v4", "IPIP flood, on the NIC under the tunnel", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(proto=4, **ul4) / inner4q, "pass", "none", profile="flood", repeat=100, total=all100)
emit("flood-v4", "IPIP flood, on the tunnel device", "l3", inner4q, "pass", "pass", profile="flood", repeat=100, total=drop89)
emit("flood-v4", "VXLAN flood, on the NIC under the tunnel", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / vx(inner4q), "pass", "none", profile="flood", repeat=100, total=all100)
emit("flood-v4", "VXLAN flood, on the VXLAN device", "l2", Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:0b") / inner4q, "pass", "pass", profile="flood", repeat=100, total=drop89)
emit("flood-v4", "802.1Q flood", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / Dot1Q(vlan=7) / v4(PLAIN), "pass", "pass", profile="flood", repeat=100, total=drop89)
emit("flood-v4", "response flood, all dropped as invalid", "l2", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / v4(bytes(query(qr=1))), "drop", "drop_invalid", profile="flood", repeat=100,
     total={"pass": 0, "drop": 100, "stats": {"drop_invalid": 100}})

meta = {
    "meta": {
        "corpus": 1,
        "scapy": scapy.VERSION,
        "now": NOW,
        "secret": SECRET.hex(),
        "prev": PREV.hex(),
        "profiles": PROFILES,
    }
}
out = sys.stdout
out.write(json.dumps(meta, sort_keys=True, separators=(",", ":")) + "\n")
for c in cases:
    out.write(json.dumps(c, sort_keys=True, separators=(",", ":")) + "\n")
