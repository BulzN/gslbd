"""Building blocks shared by corpus.py and the live tunnel test: SipHash-2-4 and
the RFC 9018 server cookie, written here in Python so that the cookies the Go
tests send were not made by the code under test, and the DNS messages as
scapy builds them. Importing this file checks the cookie code against two
vectors of RFC 9018 appendix A and the scapy DNS layout against a message
made by hand, and exits if either disagrees.
"""
import struct
import sys

try:
    from scapy.layers.dns import DNS, DNSQR, DNSRROPT, EDNS0TLV
except ImportError as e:  # the Go test turns this into a skip
    sys.stderr.write("scapy is not available: %s\n" % e)
    sys.exit(3)

def _rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & 0xFFFFFFFFFFFFFFFF


def siphash24(key, msg):
    m64 = 0xFFFFFFFFFFFFFFFF
    k0, k1 = struct.unpack("<QQ", key)
    v0 = k0 ^ 0x736F6D6570736575
    v1 = k1 ^ 0x646F72616E646F6D
    v2 = k0 ^ 0x6C7967656E657261
    v3 = k1 ^ 0x7465646279746573

    def rnd():
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & m64
        v1 = _rotl(v1, 13) ^ v0
        v0 = _rotl(v0, 32)
        v2 = (v2 + v3) & m64
        v3 = _rotl(v3, 16) ^ v2
        v0 = (v0 + v3) & m64
        v3 = _rotl(v3, 21) ^ v0
        v2 = (v2 + v1) & m64
        v1 = _rotl(v1, 17) ^ v2
        v2 = _rotl(v2, 32)

    n = len(msg)
    full = n - n % 8
    for i in range(0, full, 8):
        (m,) = struct.unpack("<Q", msg[i : i + 8])
        v3 ^= m
        rnd()
        rnd()
        v0 ^= m
    last = (n & 0xFF) << 56
    for i, b in enumerate(msg[full:]):
        last |= b << (8 * i)
    v3 ^= last
    rnd()
    rnd()
    v0 ^= last
    v2 ^= 0xFF
    for _ in range(4):
        rnd()
    return struct.pack("<Q", v0 ^ v1 ^ v2 ^ v3)


def ip_bytes(addr):
    import ipaddress

    return ipaddress.ip_address(addr).packed


def server_cookie(secret, client_cookie, ts, src_ip, version=1, reserved=b"\0\0\0"):
    """RFC 9018 section 4.2: version, reserved, timestamp, then the hash of
    client cookie, version, reserved, timestamp and the client address."""
    head = bytes([version]) + reserved + struct.pack(">I", ts)
    mac = siphash24(secret, client_cookie + head + ip_bytes(src_ip))
    return head + mac


# RFC 9018 appendix A, two of the vectors, as a check of the code above.
_RFC = [
    ("198.51.100.100", "e5e973e5a6b2a43f48e7dc849e37bfcf", 1559731985, "2464c4abcf10c957010000005cf79f111f8130c3eee29480"),
    ("2001:db8:220:1:59de:d0f4:8769:82b8", "445536bcd2513298075a5d379663c962", 1559741961, "22681ab97d52c298010000005cf7c609a6bb79d16625507a"),
]
for _ip, _sec, _ts, _want in _RFC:
    _cc = bytes.fromhex(_want[:16])
    _got = (_cc + server_cookie(bytes.fromhex(_sec), _cc, _ts, _ip)).hex()
    if _got != _want:
        sys.stderr.write("the SipHash cookie code disagrees with RFC 9018 appendix A: %s != %s\n" % (_got, _want))
        sys.exit(1)

CC = bytes.fromhex("2464c4abcf10c957")  # a client cookie


def opt(options, z=0, rclass=1232):
    """An OPT record from (code, data) pairs."""
    return DNSRROPT(rclass=rclass, z=z, rdata=[EDNS0TLV(optcode=c, optlen=len(d), optdata=d) for c, d in options])


def query(name="example.com", options=None, qr=0, opcode=0, ident=0x1234):
    """A query. options None: no EDNS at all."""
    ar = opt(options) if options is not None else None
    return DNS(id=ident, qr=qr, opcode=opcode, rd=1, qd=DNSQR(qname=name, qtype="A"), ar=ar)


def q_header(qd=1, an=0, ns=0, ar=1, flags=0x0100):
    return struct.pack(">HHHHHH", 0x4242, flags, qd, an, ns, ar)


def wire_name(labels):
    return b"".join(bytes([len(x)]) + x for x in labels) + b"\0"


def opt_rr(options, rtype=41):
    body = b"".join(struct.pack(">HH", c, len(d)) + d for c, d in options)
    return b"\0" + struct.pack(">HHIH", rtype, 1232, 0, len(body)) + body


_chk = q_header() + wire_name([b"example", b"com"]) + struct.pack(">HH", 1, 1) + opt_rr([(10, CC)])
_chk = b"\x12\x34" + _chk[2:]
if bytes(query(options=[(10, CC)])) != _chk:
    sys.stderr.write("scapy's DNS bytes differ from the hand-made message:\n%s\n%s\n" % (bytes(query(options=[(10, CC)])).hex(), _chk.hex()))
    sys.exit(1)

