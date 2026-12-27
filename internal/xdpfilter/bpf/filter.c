// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of gslbd and is licensed like the rest of it. The object
// declares "Dual MIT/GPL" in the LICENSE string at the end, because the kernel
// refuses GPL-only helper functions to any other string, and it does not
// accept AGPL. Keep that string, or the program will not load. See
// docs/licenses.md.
//
// XDP pre-filter for gslbd. On a native driver it runs on the receive path
// before the kernel allocates a socket buffer. On an interface with no
// native XDP support (veth in generic mode, and the tunnel devices
// WireGuard, IPIP and GRE, which have no native hook at all) it runs in
// generic mode, after the skb exists, so the per-packet saving there is
// smaller. It is a filter either way.
//
// For UDP to the configured DNS ports, in this order:
//   1. Runts (a UDP length too short for a DNS header) and DNS responses
//      (QR set: reflection traffic aimed at us) are dropped.
//   2. Exempt networks (an LPM trie) pass.
//   3. DNS cookie check (RFC 7873, RFC 9018). A query whose server cookie
//      carries a valid SipHash-2-4 MAC for its source address, made with
//      the secret gslbd uses (or the previous one during a rotation,
//      RFC 9018 section 5), and a fresh timestamp, proves that the source
//      received an earlier response: its address is not spoofed.
//   4. Queries without that proof share a global budget (GCRA per CPU, so
//      no cache line is shared between CPUs). A flood from spoofed, random
//      sources has no proof and dies here, before the per-network table
//      below would have to insert one entry per forged network.
//   5. Every query, proven or not, then meets the budget of its source
//      network (IPv4 /N, IPv6 /M): GCRA with one theoretical arrival time
//      per network in an LRU hash, updated with compare-and-swap, so the
//      budget is exact across CPUs.
//
// With xdp.bypass, a query that passes goes straight to the reader thread of its
// receive queue through an AF_XDP socket, and the kernel's network stack never
// sees it. Whatever is not a plain query for an address gslbd listens on (a
// fragment, a VLAN tag, IP options, a frame longer than 1514 bytes) takes the
// normal path, and so does everything when nobody listens on that queue.
//
// All other traffic passes untouched. Frames may carry up to two VLAN tags;
// on an L3 interface the packet starts at the IP header. The program is
// fragment-aware (xdp.frags): it reads only the first buffer, so drivers
// accept it on jumbo-MTU interfaces, and a DNS message split across buffers
// (its payload not in the first one) is treated as unproven, never dropped
// for being short.
//
// Toolchain: compile with clang and -mcpu=v3. The compare-and-swap on a map
// value needs kernel 5.12+, and xdp.frags needs 5.18+ with a multi-buffer
// driver; the loader retries without the frags flag on older kernels.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct settings {
	__u64 period_ns;      // ns between conforming queries from one network; 0: filter off
	__u64 burst_ns;       // burst tolerance
	__u64 uv_period_ns;   // per CPU: ns between unproven queries; 0: no global budget
	__u64 uv_burst_ns;    // burst tolerance of that budget
	__s64 wall_offset_ns; // CLOCK_REALTIME - CLOCK_MONOTONIC, kept fresh by the loader
	__u64 k0, k1;         // SipHash key (current cookie secret), precomputed
	__u64 pk0, pk1;       // SipHash key (previous cookie secret), for rotation
	__u64 v6_mask_hi;     // first 8 bytes of the IPv6 prefix mask, network order
	__u64 v6_mask_lo;     // last 8 bytes
	__u32 v4_mask;        // IPv4 prefix mask, network byte order
	__u8 l3;              // 1: no link-layer header (the packet starts at IP)
	__u8 cookies;         // 1: check cookies
	__u8 has_prev;        // 1: pk0/pk1 hold a previous secret to also try
	__u8 bypass;          // 1: hand queries to the AF_XDP sockets in xsks
	__u16 ports[4];       // DNS ports, network byte order; 0: unused
	__u16 mac[3];         // of the interface
	__u16 pad;
};

struct key {
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

struct lpm4 {
	__u32 prefixlen;
	__u32 addr;
};

struct lpm6 {
	__u32 prefixlen;
	__u8 addr[16];
};

// Verdicts, each counted once per DNS packet.
enum {
	ST_PASS,            // passed, no cookie proof
	ST_DROP_RATE,       // over its network's budget
	ST_DROP_INVALID,    // runt or response
	ST_EXEMPT,          // exempt network
	ST_PASS_COOKIE,     // passed with a valid server cookie
	ST_DROP_UNVERIFIED, // no proof, over the global budget
	ST_MAX
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct settings);
} settings_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536); // resized by the loader
	__type(key, struct key);
	__type(value, __u64);
} tat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm4);
	__type(value, __u8);
} exempt4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm6);
	__type(value, __u8);
} exempt6 SEC(".maps");

// The global budget for unproven queries: one theoretical arrival time per
// CPU. Each CPU gets rate/ncpu; no atomics, no shared cache line.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} uv_tat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ST_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

// What gslbd listens on. IPv4 addresses are v4-mapped.
struct addr_port {
	__u8 addr[16];
	__u16 port; // network byte order
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct addr_port);
	__type(value, __u8);
} own SEC(".maps");

// The AF_XDP socket of each receive queue.
struct {
	__uint(type, BPF_MAP_TYPE_XSKMAP);
	__uint(max_entries, 1); // resized by the loader
	__type(key, __u32);
	__type(value, __u32);
} xsks SEC(".maps");

static __always_inline void count(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &i);
	if (v)
		*v += 1;
}

static __always_inline int dns_port(const struct settings *cfg, __u16 port)
{
#pragma unroll
	for (int i = 0; i < 4; i++)
		if (cfg->ports[i] && cfg->ports[i] == port)
			return 1;
	return 0;
}

// Bounded reads at a variable offset from the start of the DNS message.
// MAX_OFF bounds every offset so the verifier can check the access.
#define MAX_OFF 1024

static __always_inline int ld8(__u8 *dns, void *end, __u32 off, __u32 *out)
{
	if (off > MAX_OFF)
		return -1;
	__u8 *p = dns + off;
	if ((void *)(p + 1) > end)
		return -1;
	*out = p[0];
	return 0;
}

static __always_inline int ld16(__u8 *dns, void *end, __u32 off, __u32 *out)
{
	if (off > MAX_OFF)
		return -1;
	__u8 *p = dns + off;
	if ((void *)(p + 2) > end)
		return -1;
	*out = ((__u32)p[0] << 8) | p[1];
	return 0;
}

// le64 reads 8 bytes as a little-endian integer on any host byte order.
static __always_inline __u64 le64(const __u8 *b)
{
	return (__u64)b[0] | (__u64)b[1] << 8 | (__u64)b[2] << 16 | (__u64)b[3] << 24 |
	       (__u64)b[4] << 32 | (__u64)b[5] << 40 | (__u64)b[6] << 48 | (__u64)b[7] << 56;
}

#define ROTL(x, b) (__u64)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND                                                                   \
	do {                                                                       \
		v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32);          \
		v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2;                             \
		v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0;                             \
		v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32);          \
	} while (0)

// siphash24 over m[0..n-1], words already little-endian decoded; the last
// word carries the message length in its top byte (SipHash's padding). The
// key words k0/k1 are precomputed by the loader (le64 of the 16-byte
// secret), so the hot path does no key byte-loads.
static __always_inline __u64 siphash24(__u64 k0, __u64 k1, const __u64 *m, int n)
{
	__u64 v0 = k0 ^ 0x736f6d6570736575ULL, v1 = k1 ^ 0x646f72616e646f6dULL;
	__u64 v2 = k0 ^ 0x6c7967656e657261ULL, v3 = k1 ^ 0x7465646279746573ULL;
#pragma unroll
	for (int i = 0; i < 5; i++) {
		if (i >= n)
			break;
		v3 ^= m[i];
		SIPROUND;
		SIPROUND;
		v0 ^= m[i];
	}
	v2 ^= 0xff;
	SIPROUND;
	SIPROUND;
	SIPROUND;
	SIPROUND;
	return v0 ^ v1 ^ v2 ^ v3;
}

// valid_cookie finds the COOKIE option of a query and checks its server
// cookie (RFC 9018: version 1, 16 bytes, timestamp within -300..+3600 s,
// hash over client cookie | version | reserved | timestamp | source IP).
// The OPT record must be the first additional record, as every resolver
// sends it; anything else counts as no proof. ip is 4 or 16 bytes. now is
// the monotonic clock in ns, read once by the caller (one ktime call per
// packet, shared with the rate limiters). It becomes wall-clock seconds only
// below, after a well-formed cookie has been found: that is a 64-bit divide,
// which the many packets without a cookie must not pay for. The current
// secret is tried first, then the previous one if the loader provided one,
// so a secret rotation does not strand clients.
static __always_inline int valid_cookie(const struct settings *cfg, __u8 *dns, void *end,
					__u32 len, const __u8 *ip, int iplen, __u64 now)
{
	__u32 qd, an, ns, ar;
	if (ld16(dns, end, 4, &qd) || ld16(dns, end, 6, &an) || ld16(dns, end, 8, &ns) ||
	    ld16(dns, end, 10, &ar))
		return 0;
	if (qd != 1 || an != 0 || ns != 0 || ar == 0)
		return 0;
	__u32 off = 12, l;
	int i;
	for (i = 0; i < 128; i++) { // labels of the question name
		// A name is at most 255 octets with its root byte (RFC 1035
		// 2.3.4): the bytes taken so far plus at least one more must fit.
		if (off - 12 >= 255)
			return 0;
		if (ld8(dns, end, off, &l))
			return 0;
		if (l == 0)
			break;
		if (l > 63)
			return 0; // no compression in a question
		off += l + 1;
	}
	if (i == 128)
		return 0;
	off += 1 + 4; // root label, QTYPE, QCLASS
	__u32 root, type, rdlen;
	if (ld8(dns, end, off, &root) || ld16(dns, end, off + 1, &type) ||
	    ld16(dns, end, off + 9, &rdlen))
		return 0;
	if (root != 0 || type != 41)
		return 0;
	__u32 p = off + 11, lim = p + rdlen;
	if (lim > len)
		return 0;
	for (i = 0; i < 8; i++) { // EDNS options
		__u32 code, olen;
		if (p + 4 > lim || ld16(dns, end, p, &code) || ld16(dns, end, p + 2, &olen))
			return 0;
		if (code == 10) {
			if (olen != 24 || p + 4 + 24 > lim || p > MAX_OFF)
				return 0;
			__u8 *c = dns + p + 4;
			if ((void *)(c + 24) > end)
				return 0;
			if (c[8] != 1) // server cookie version
				return 0;
			__u32 ts = (__u32)c[12] << 24 | (__u32)c[13] << 16 | (__u32)c[14] << 8 | c[15];
			__u32 now_s = (__u32)((now + cfg->wall_offset_ns) / 1000000000ULL);
			__s32 age = (__s32)(now_s - ts); // RFC 1982 serial arithmetic
			if (age > 3600 || age < -300)
				return 0;
			__u64 m[5] = {};
			int n;
			m[0] = le64(c);
			m[1] = le64(c + 8);
			if (iplen == 4) {
				m[2] = (__u64)ip[0] | (__u64)ip[1] << 8 | (__u64)ip[2] << 16 |
				       (__u64)ip[3] << 24 | (__u64)20 << 56;
				n = 3;
			} else {
				m[2] = le64(ip);
				m[3] = le64(ip + 8);
				m[4] = (__u64)32 << 56;
				n = 5;
			}
			__u64 mac = le64(c + 16);
			if (siphash24(cfg->k0, cfg->k1, m, n) == mac)
				return 1;
			if (cfg->has_prev && siphash24(cfg->pk0, cfg->pk1, m, n) == mac)
				return 1;
			return 0;
		}
		p += 4 + olen;
	}
	return 0;
}

// pass lets a query through: to its reader when it can take it, else to the
// kernel.
static __always_inline int pass(struct xdp_md *ctx, int direct)
{
	return direct ? bpf_redirect_map(&xsks, ctx->rx_queue_index, XDP_PASS) : XDP_PASS;
}

// The longest frame a reader takes. Its buffers hold more, and no reply is longer.
#define MAX_FRAME 1514

SEC("xdp.frags")
int dns_filter(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	__u32 zero = 0;
	struct settings *cfg = bpf_map_lookup_elem(&settings_map, &zero);
	if (!cfg || cfg->period_ns == 0)
		return XDP_PASS;

	void *l3 = data;
	__u16 proto;
	int ours = 0; // sent to the MAC address of this interface
	if (cfg->l3) {
		__u8 *v = data;
		if ((void *)(v + 1) > end)
			return XDP_PASS;
		__u8 ver = v[0] >> 4;
		if (ver == 4)
			proto = bpf_htons(ETH_P_IP);
		else if (ver == 6)
			proto = bpf_htons(ETH_P_IPV6);
		else
			return XDP_PASS; // not IP: not ours to police
	} else {
		struct ethhdr *eth = data;
		if ((void *)(eth + 1) > end)
			return XDP_PASS;
		proto = eth->h_proto;
		l3 = eth + 1;
		__u16 *to = data;
		ours = to[0] == cfg->mac[0] && to[1] == cfg->mac[1] && to[2] == cfg->mac[2];
#pragma unroll
		for (int i = 0; i < 2; i++) { // 802.1Q / 802.1ad tags
			if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD))
				break;
			__u16 *tag = l3;
			if ((void *)(tag + 2) > end)
				return XDP_PASS;
			proto = tag[1];
			l3 = tag + 2;
		}
	}

	struct key k = {};
	struct udphdr *udp;
	int exempt = 0;
	__u8 src[16] = {};
	int srclen = 0;
	struct addr_port dst = {};
	__u64 frame = end - data;
	int plain = cfg->bypass && ours && l3 == data + sizeof(struct ethhdr) && frame <= MAX_FRAME;
	__u16 l3len;

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > end || ip->protocol != IPPROTO_UDP)
			return XDP_PASS;
		if (ip->frag_off & bpf_htons(0x3fff)) // fragments: the stack reassembles them
			return XDP_PASS;
		__u32 ihl = (ip->ihl & 0xf) * 4;
		if (ihl < sizeof(*ip))
			return XDP_PASS;
		udp = (void *)ip + ihl;
		if ((void *)(udp + 1) > end)
			return XDP_PASS;
		if (!dns_port(cfg, udp->dest))
			return XDP_PASS;
		k.family = 4;
		__u32 net = ip->saddr & cfg->v4_mask;
		__builtin_memcpy(k.addr, &net, 4);
		__builtin_memcpy(src, &ip->saddr, 4);
		srclen = 4;
		dst.addr[10] = dst.addr[11] = 0xff;
		__builtin_memcpy(dst.addr + 12, &ip->daddr, 4);
		l3len = bpf_ntohs(ip->tot_len);
		if (ihl != sizeof(*ip))
			plain = 0;
		l3len -= sizeof(*ip);
		if (l3len > frame - sizeof(struct ethhdr) - sizeof(*ip))
			plain = 0;
		struct lpm4 lk = {.prefixlen = 32, .addr = ip->saddr};
		exempt = bpf_map_lookup_elem(&exempt4, &lk) != 0;
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > end || ip6->nexthdr != IPPROTO_UDP)
			return XDP_PASS; // extension headers: left to the stack
		udp = (void *)(ip6 + 1);
		if ((void *)(udp + 1) > end)
			return XDP_PASS;
		if (!dns_port(cfg, udp->dest))
			return XDP_PASS;
		k.family = 6;
		// Two precomputed masks, two ANDs, instead of a 16-byte loop.
		__u64 hi, lo;
		__builtin_memcpy(&hi, &ip6->saddr.in6_u.u6_addr8[0], 8);
		__builtin_memcpy(&lo, &ip6->saddr.in6_u.u6_addr8[8], 8);
		__builtin_memcpy(src, &hi, 8);
		__builtin_memcpy(src + 8, &lo, 8);
		hi &= cfg->v6_mask_hi;
		lo &= cfg->v6_mask_lo;
		__builtin_memcpy(k.addr, &hi, 8);
		__builtin_memcpy(k.addr + 8, &lo, 8);
		srclen = 16;
		__builtin_memcpy(dst.addr, ip6->daddr.in6_u.u6_addr8, 16);
		l3len = bpf_ntohs(ip6->payload_len);
		if (l3len > frame - sizeof(struct ethhdr) - sizeof(*ip6))
			plain = 0;
		struct lpm6 lk = {.prefixlen = 128};
		__builtin_memcpy(lk.addr, ip6->saddr.in6_u.u6_addr8, 16);
		exempt = bpf_map_lookup_elem(&exempt6, &lk) != 0;
	} else {
		return XDP_PASS;
	}

	// The UDP length, not data_end, says how big the DNS message is:
	// Ethernet pads short frames to 60 bytes, so a runt arrives followed by
	// padding that would otherwise look like a header.
	__u8 *dns = (void *)(udp + 1);
	__u16 ulen = bpf_ntohs(udp->len);
	if (ulen < sizeof(*udp) + 12) { // declared too short for a DNS header
		count(ST_DROP_INVALID);
		return XDP_DROP;
	}
	// QR set means a response aimed at us (reflection). Only drop when the
	// flags byte is actually in this buffer; with xdp.frags it may be in a
	// later one, and a short first buffer is not grounds to drop.
	if ((void *)(dns + 3) <= end && (dns[2] & 0x80)) {
		count(ST_DROP_INVALID);
		return XDP_DROP;
	}
	if (plain && ulen <= l3len) {
		dst.port = udp->dest;
		plain = bpf_map_lookup_elem(&own, &dst) != 0;
	} else {
		plain = 0;
	}
	if (exempt) {
		count(ST_EXEMPT);
		return pass(ctx, plain);
	}

	__u64 now = bpf_ktime_get_ns();
	__u32 len = ulen - sizeof(*udp);
	int proven = cfg->cookies && valid_cookie(cfg, dns, end, len, src, srclen, now);
	if (!proven && cfg->uv_period_ns) {
		__u64 *ut = bpf_map_lookup_elem(&uv_tat, &zero);
		if (ut) {
			__u64 t = *ut > now ? *ut : now;
			if (t - now > cfg->uv_burst_ns) {
				count(ST_DROP_UNVERIFIED);
				return XDP_DROP;
			}
			*ut = t + cfg->uv_period_ns;
		}
	}
	__u32 ok = proven ? ST_PASS_COOKIE : ST_PASS;

	__u64 *tp = bpf_map_lookup_elem(&tat, &k);
	if (!tp) {
		__u64 t = now + cfg->period_ns;
		bpf_map_update_elem(&tat, &k, &t, BPF_NOEXIST);
		count(ok);
		return pass(ctx, plain);
	}
	// GCRA without RRL's debt: a flooding network keeps its exact budget.
#pragma unroll
	for (int i = 0; i < 4; i++) {
		__u64 old = *(volatile __u64 *)tp;
		__u64 t = old > now ? old : now;
		if (t - now > cfg->burst_ns) {
			count(ST_DROP_RATE);
			return XDP_DROP;
		}
		if (__sync_val_compare_and_swap(tp, old, t + cfg->period_ns) == old) {
			count(ok);
			return pass(ctx, plain);
		}
	}
	count(ok); // persistent contention: let userspace RRL decide
	return pass(ctx, plain);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
