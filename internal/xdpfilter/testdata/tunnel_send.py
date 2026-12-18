#!/usr/bin/env python3
"""Send scapy packets into a real tunnel and say what the XDP filter on the far
end must count. Used by e2e/tunnel_priv_test.go.

The packets are the inner ones: they go out of the tunnel device on this side,
the kernel encapsulates them (IPIP, SIT, ip6tnl, GRE, WireGuard, VXLAN), and
the filter on the tunnel device of the other side sees them after the kernel
has taken the tunnel off. They are written to a raw socket, so each leaves
exactly as built, including the ones no UDP socket would send (a runt, an IPv4
fragment, an extension header).

The expectations are the same ones corpus.py states for the same packets.

Writes one JSON object on stdout:
  {"sent": N, "expect": {"pass": a, "pass_cookie": b, "drop_invalid": c}, "names": [...]}
Exit status 3 when scapy is missing.
"""
import argparse
import json
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from scapy.layers.inet import ICMP, IP, TCP, UDP, IPOption_NOP
    from scapy.layers.inet6 import (
        ICMPv6EchoRequest,
        IPv6,
        IPv6ExtHdrFragment,
        IPv6ExtHdrHopByHop,
    )
    from scapy.packet import Raw
    from xdppkt import CC, query, server_cookie
except ImportError as e:
    sys.stderr.write("scapy is not available: %s\n" % e)
    sys.exit(3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--family", choices=["v4", "v6"], required=True)
    ap.add_argument("--src", required=True, help="overlay address of this side")
    ap.add_argument("--dst", required=True, help="overlay address of the server")
    ap.add_argument("--port", type=int, default=5353)
    ap.add_argument("--secret", required=True, help="the server's cookie secret, 32 hex digits")
    ap.add_argument("--gap", type=float, default=0.02, help="seconds between packets")
    a = ap.parse_args()

    secret = bytes.fromhex(a.secret)
    now = int(time.time())

    def with_cookie(ts=now, key=secret):
        sc = server_cookie(key, CC, ts, a.src)
        return bytes(query(options=[(10, CC + sc)]))

    if a.family == "v4":
        def mk(payload, dport=a.port, **kw):
            return IP(src=a.src, dst=a.dst, **kw) / UDP(sport=40001, dport=dport) / Raw(payload)
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        target = (a.dst, 0)
    else:
        def mk(payload, dport=a.port, **kw):
            return IPv6(src=a.src, dst=a.dst, **kw) / UDP(sport=40001, dport=dport) / Raw(payload)
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
        target = (a.dst, 0, 0, 0)

    plain = bytes(query())
    resp = bytes(query(qr=1))
    # (name, packet, the counter that must move or None)
    pkts = [
        ("query", mk(plain), "pass"),
        ("client cookie only", mk(bytes(query(options=[(10, CC)]))), "pass"),
        ("valid server cookie", mk(with_cookie()), "pass_cookie"),
        ("cookie made with another secret", mk(with_cookie(key=bytes(16))), "pass"),
        ("expired cookie", mk(with_cookie(ts=now - 4000)), "pass"),
        ("runt, UDP length 19", None, "drop_invalid"),
        ("response, QR set", mk(resp), "drop_invalid"),
        ("UDP to port 9", mk(plain, dport=9), None),
        ("TCP SYN to the DNS port", (IP(src=a.src, dst=a.dst) if a.family == "v4" else IPv6(src=a.src, dst=a.dst)) / TCP(sport=40001, dport=a.port, flags="S"), None),
    ]
    runt = mk(b"x" * 11)
    runt[UDP].len = 19
    pkts[5] = (pkts[5][0], runt, pkts[5][2])
    if a.family == "v4":
        pkts += [
            ("IPv4 options (IHL 6)", mk(plain, options=[IPOption_NOP()] * 4), "pass"),
            ("first fragment", IP(src=a.src, dst=a.dst, flags="MF", id=7, proto=17) / bytes(UDP(sport=40001, dport=a.port, len=1408)) / Raw(plain), None),
            ("ICMP echo", IP(src=a.src, dst=a.dst) / ICMP(), None),
        ]
    else:
        pkts += [
            ("hop-by-hop header", IPv6(src=a.src, dst=a.dst) / IPv6ExtHdrHopByHop() / UDP(sport=40001, dport=a.port) / Raw(plain), None),
            ("atomic fragment header", IPv6(src=a.src, dst=a.dst) / IPv6ExtHdrFragment(offset=0, m=0, id=9) / UDP(sport=40001, dport=a.port) / Raw(plain), None),
            ("ICMPv6 echo", IPv6(src=a.src, dst=a.dst) / ICMPv6EchoRequest(), None),
        ]

    expect = {"pass": 0, "pass_cookie": 0, "drop_invalid": 0}
    names = []
    for name, p, stat in pkts:
        sock.sendto(bytes(p), target)
        names.append(name)
        if stat:
            expect[stat] += 1
        time.sleep(a.gap)
    json.dump({"sent": len(pkts), "expect": expect, "names": names}, sys.stdout)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
