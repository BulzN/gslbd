# The XDP pre-filter

This document describes the in-kernel filter in `internal/xdpfilter`. The
limits are written here because a flood is a bad time to discover them.
It says what the filter does, what it needs, how to size it, what it
cannot do, and which test backs each claim. Where a claim has not been
verified, the text says so.

## 1. Purpose

A DNS server pays most of its cost in the kernel, before it sees a query. A flood therefore consumes CPU long before any application logic runs. The filter moves the cheapest decisions to the earliest point of the receive path, so that a packet that will be dropped is dropped there.

The filter is optional, it is off by default, and it never answers a query. It only decides whether a packet is passed to the normal stack or dropped. With `bypass: true` it can also hand a query to `gslbd` directly, which section 10 describes.

## 2. Position in the packet path

Where the program runs depends on the interface.

| Interface | Mode | Where the program runs | Saving |
|---|---|---|---|
| Physical NIC with an XDP driver | native | In the driver, before a socket buffer exists. | Largest. |
| veth, and drivers without XDP support | generic | After the socket buffer has been allocated. | Smaller. |
| WireGuard, IPIP, GRE and other tunnels | generic | After the socket buffer has been allocated. | Smaller. |

Tunnel devices have no native XDP hook, so on them the filter always runs in generic mode. It still drops the packets it should, but it does not avoid the allocation cost. A deployment that relies on driver-level performance must use a physical interface or a driver with native support.

Native mode was verified on a real `virtio_net` interface and on a physical NIC with the `ena` driver (section 9.1). Generic mode was verified on the loopback device, on veth, and on real kernel tunnel devices, IPIP, SIT, ip6tnl (both families), WireGuard and VXLAN, with real packets and real DNS queries (section 2.1). GRE could not be created in the test kernel, so it is covered only by the packet corpus.

### 2.1 Packet environments

The filter sees the packet the kernel hands to the device it is attached to. On a tunnel device that is the inner packet, after the kernel has removed the tunnel. On the underlying device it is the outer packet, which is not a DNS query for the program unless the tunnel itself uses the policed port. The table lists what was tested. "Corpus" is `TestScapyCorpus`, scapy packets run through `BPF_PROG_TEST_RUN` in both modes, 386 cases with expectations written by hand in `testdata/corpus.py`. "Live" is `TestXDPTunnelPackets` and `TestXDPTunnelFlood`, real tunnel devices in a network namespace, generic mode, scapy packets and real DNS queries.

| Packet kind | Mode | Verdict | Test |
|---|---|---|---|
| Ethernet, IPv4 or IPv6, UDP DNS query, no cookie | L2 | pass, counted `pass` (over budget, `drop_rate`) | corpus, `TestXDPFloodFilter` |
| Query with a client cookie only | L2, L3 | pass, `pass` | corpus, live |
| Query with a valid server cookie, current or previous secret | L2, L3 | pass, `pass_cookie` | corpus, live, `TestXDPCookieRotation` |
| Cookie made with another secret, expired, or for another source address | L2, L3 | pass, `pass` (unproven) | corpus, live |
| Response (QR set), UDP length below 20 | L2, L3 | drop, `drop_invalid` | corpus, live |
| 802.1Q and 802.1ad (one or two tags) | L2 | as the inner packet | corpus |
| Three VLAN tags, non-IP frames (ARP) | L2 | pass, not counted | corpus |
| IPv4 options (IHL above 5) | L2, L3 | as without options | corpus, live |
| IPv4 fragments, IPv6 extension headers (hop-by-hop, fragment, routing, destination) | L2, L3 | pass, not counted | corpus, live |
| Lying UDP or IP lengths, truncated packets | L2, L3 | per the length rules of section 4.1 | corpus |
| Query names of 255 bytes or more, compressed names, nine EDNS options | L2, L3 | pass, `pass` (unproven) | corpus |
| TCP, ICMP, ICMPv6, UDP to another port | L2, L3 | pass, not counted | corpus, live |
| Inner packet of IPIP, SIT, ip6tnl, GRE, on the tunnel device | L3 | as the inner packet | corpus, live (GRE, corpus only) |
| Inner packet of WireGuard, on the `wg` device | L3 | as the inner packet | corpus, live |
| Inner Ethernet frame of VXLAN, on the VXLAN device | L2 | as the inner packet | corpus, live |
| The same tunnels on the underlying device (outer packet) | L2 | pass, not counted | corpus, live |
| WireGuard handshake (148 bytes) and transport on UDP 51820 | L2, L3 | pass, not counted, unless 51820 is a policed port | corpus, live |
| Flood from one address through each tunnel | L3, VXLAN L2 | dropped (`drop_rate`), a cookie client in another network is unaffected | live, `TestXDPTunnelFlood` |

The L3 mode is chosen from the type of the device, so no setting is needed for a tunnel. The live tests check that the kernel reports the type the program assumes.

## 3. Requirements

| Item | Requirement | Reason |
|---|---|---|
| Kernel | 5.12 or later | Compare-and-swap on a map value. |
| Kernel, multi-buffer | 5.18 or later, and a driver that supports it | The `xdp.frags` flag, needed for jumbo frames. |
| NIC settings, native mode | The driver decides. `ena` needs an MTU of 3498 or less and at most half of its queues in use. | Section 3.2. |
| Compiler, only at build time | clang 14 or later, option `-mcpu=v3`. `make bpf` and the image build bring their own | Without the option the verifier refuses the program. |
| Capabilities | CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON | Load and attach. |
| Placement | A node, not a restricted pod | The Pod Security restricted profile forbids these capabilities. |

The compiled objects are not committed. `make bpf` builds them from `internal/xdpfilter/bpf/filter.c` in a container, and so does the image build. A `gslbd` built without them runs, but refuses a configuration with `xdp` in it. `TestLayout` compares the structures on both sides.

### 3.1 Drivers without multi-buffer support

The program is marked fragment-aware. A driver that lacks multi-buffer support can refuse such a program at attach time. When that happens, `Attach` loads the program again without the flag and tries once more. The error returned, if both attempts fail, reports both causes.

An interface with a jumbo MTU needs the fragment-aware program. If the driver cannot take it, both attempts fail (section 3.2).

The retry path was exercised with a forced failure (test `TestAttachRetriesWithoutFrags`). A driver that refuses the first program and accepts the second has not been observed. `ena` on kernel 7.0 has no multi-buffer support for an MTU of 9001, but it accepts the fragment-aware program as soon as the MTU fits one buffer, so the retry was not needed there.

### 3.2 Drivers that refuse the interface's settings

A driver can support XDP and still refuse it for the current settings of the interface. The kernel then returns "invalid argument" and nothing more, and the driver writes the reason to the kernel log only. This was measured on an AWS instance (`ena`, kernel 7.0, 4 queues), whose default settings are the first row.

| MTU | Queues in use | `native` and `auto` | `generic` |
|---|---|---|---|
| 9001 | 4 of 4 | refused, "MTU (9001) is larger than the maximum allowed MTU (3498)" | attached |
| 9001 | 2 of 4 | refused, the same reason | not tried |
| 3498 | 4 of 4 | refused, "channel count should be at most half of the maximum" | not tried |
| 3498 | 2 of 4 | attached, native | not tried |

Three things follow.

1. `mode: auto` does not fall back to generic mode here. The kernel chooses native mode because the driver has it, and does not try again when the driver refuses. `gslbd` then exits at start. It does not run without the filter that was asked for.
2. On such a host, set the interface first (`ip link set dev ens5 mtu 3498`, `ethtool -L ens5 combined 2`) and make both settings permanent in the network configuration, or use `mode: generic`.
3. The error from `gslbd` names these causes and points to the kernel log.

## 4. Decision order

For a UDP packet to a configured DNS port, the program applies these steps in order. All other traffic passes unchanged.

1. A UDP length too short for a DNS header is dropped. A response (the QR bit set) is dropped, because it is reflection traffic aimed at the server.
2. A source in an exempt network passes.
3. The server cookie is checked (RFC 7873 and RFC 9018). A valid cookie proves that the source received an earlier reply, so its address is not forged.
4. A query without that proof is charged to a global budget. The budget is kept per CPU, with no shared cache line.
5. Every query, proven or not, is then charged to the budget of its source network, using the generic cell rate algorithm (ITU-T I.371, Annex A) with one theoretical arrival time per network.

Step 4 comes before step 5 on purpose. A flood from random forged sources has no proof, so it is stopped by the global budget before the per-network table has to hold one entry for each forged network.

### 4.1 What counts as a runt

Only the UDP length decides. A frame can be shorter than a DNS header for two different reasons. The packet may be genuinely too short, or the driver may have delivered only the first buffer of a multi-buffer packet. The second case must not be dropped. For this reason the program drops a packet only if its declared UDP length is below 20 bytes, and it checks the QR bit only when that byte lies inside the first buffer. A packet whose DNS header is cut by the buffer is treated as unproven and passes to the later steps. Tests, `TestShortFirstBuffer`, `TestPassAndDropRules`.

### 4.2 Interfaces without a link-layer header

On such an interface the packet begins at the IP header, and the first four bits give the version. Version 4 and version 6 are parsed. Any other value passes untouched, and it is neither counted nor charged to a budget. Test, `TestL3VersionCheck`.

Up to two VLAN tags (802.1Q and 802.1ad) are skipped on Ethernet. Test, `TestLinkLayers`.

## 5. Configuration and sizing

The settings are in the `xdp` block. The defaults are the values in `examples/gslb.yaml`.

### 5.1 The per-network budget

`queries_per_second` and `burst` set the budget of one source network. `ipv4_prefix` (default 24) and `ipv6_prefix` (default 56) set the network size. The budget is exact across CPUs, because the table entry is updated with an atomic compare-and-swap.

All prefix lengths from 8 to 32 for IPv4, and from 16 to 128 for IPv6, were tested, including lengths that fall inside a byte and lengths that cross the middle of an IPv6 address. Test, `TestPrefixMasks`.

### 5.2 The table size and eviction

`table_size` is the number of source networks the table holds. When it is full, the least recently used entry is evicted.

An eviction resets the evicted network to a full burst. It therefore makes the filter more permissive toward that network, not less. This is the opposite of the common concern that eviction penalises well-behaved clients. The real consequence is that an attacker who uses many networks can obtain a fresh burst each time an entry of theirs is evicted.

The global budget of step 4 limits this for unproven traffic. An attacker who completes the cookie exchange is limited only by the per-network budget, and churn weakens that. The practical rule is to set `table_size` to at least twice the number of distinct source networks active within the window in which entries are kept. The memory in use can be read with `bpftool map show`.

### 5.3 The global budget for unproven queries

`unverified_queries_per_second_per_cpu` is a rate per receiving CPU. It is not a total.

The budget admitted by an interface is the per-CPU rate multiplied by the number of CPUs that receive unproven traffic. Receive-side scaling decides that number. Traffic spread over N queues admits N buckets. Traffic concentrated on one queue admits one. The test `TestUnverifiedBudgetIsPerCPU` measures this directly, by pinning the program to one CPU and to two. With a rate of 10 per second and one second of burst, one CPU admitted 11 queries and two CPUs admitted 22.

To admit about T unproven queries per second in total over Q queues with an even spread, set the per-CPU rate to T divided by Q. If the spread is uneven, the admitted total is lower than T, and first-time clients that land on a busy queue are dropped more often than the others. A single global counter would remove this effect, but all CPUs would then contend for one cache line at flood rates. That is the reason for the per-CPU design. A scheme that rebalances the shares from measured per-CPU demand is possible. It has not been built, because no skewed deployment has been measured yet.

The rate must also respect the neighbour table when forged sources can lie inside the server's own network (RFC 6583). Each admitted forged query holds a neighbour entry for about three seconds, so the rate multiplied by three should stay below the neighbour table limit (`gc_thresh3`, 1024 by default). Test, `TestChaosNeighborExhaustion`.

## 6. Cookie secrets and rotation

RFC 9018 recommends that a server rotate its secret. During a rotation, clients still hold cookies made with the old secret. If the filter accepted only the new secret, every client would become unproven at the same moment and would meet the global budget together.

For this reason the filter holds two keys, the current secret and, while configured, the previous one (`dns.cookie_secret_previous`). It tries the current key first and the previous key only on a miss, so the second hash is paid only by a packet that would otherwise be unproven.

The secrets are read once, when the process starts. A rotation takes effect on restart or on an upgrade with `SIGUSR2`. The filter is given the same values as the DNS server, never the values of a reloaded configuration, so that the kernel and the server always agree on which cookies are valid. Tests, `TestPreviousSecret` for the program, and `TestXDPCookieRotation` for the whole path through the daemon. The second test includes a control case. With the previous secret dropped, the same query is unproven.

The settings struct is rewritten in place, and the kernel does not copy a map value atomically. A packet that arrives during a rewrite may see a mixture of old and new fields. The cookie keys fail closed. A half-written key makes a valid cookie look invalid, and the query meets the global budget. No rewrite makes the filter more permissive.

### 6.1 The wall clock

The program compares the cookie timestamp with the wall clock. It derives the wall clock from the monotonic clock and an offset that the loader refreshes every 30 seconds. A step of the system clock is therefore followed after at most 30 seconds. A cookie is accepted if its age is between minus 300 and plus 3600 seconds, so a step smaller than five minutes is harmless. A larger step makes cookies look expired for up to 30 seconds, and they then meet the global budget.

The monotonic clock stops while a machine is suspended, which does not occur on servers.

## 7. Cost per packet

The cost was measured with `BPF_PROG_TEST_RUN`, which the kernel times itself, over one million runs per path. The comparison between the previous program and the present one used an interleaved design. The two test binaries ran alternately, 25 rounds each, pinned to one CPU of the same machine, and the table gives medians. A single run was found to vary by more than 40 percent on a shared host. Only a comparison of this kind should be trusted.

Machine, Intel Xeon (Skylake), two vCPUs under KVM, kernel 6.8, shared with other workloads.

| Path | Previous | Present | Change |
|---|---|---|---|
| Not a DNS port | 25 ns | 24 ns | no change |
| Per-network budget, IPv4, drop | 103 ns | 99 ns | −4 percent |
| Per-network budget, IPv6, drop | 110 ns | 102 ns | −7 percent |
| No cookie, global budget, drop | 76 ns | 76 ns | no change |
| Client cookie only, global budget, drop | 92 ns | 91 ns | no change |
| Valid IPv4 cookie, verified | 219 ns | 179 ns | −18 percent |
| Valid IPv6 cookie, verified | 253 ns | 205 ns | −19 percent |

The gain on the cookie paths comes from three changes. The SipHash key is split into two 64-bit words once, by the loader, instead of by sixteen byte loads on each packet. The clock is read once per packet instead of twice. The division that turns the clock into seconds is done only after a well-formed cookie has been found. The last change matters. When the division was done for every packet, the path for a client cookie only became about 10 percent slower, and the interleaved comparison showed it.

The IPv6 gain on the per-network path comes from replacing a loop of sixteen byte operations by two 64-bit masks. It is small and the ranges of the two programs overlap, so it should be read as "not slower, probably a little faster".

A configured exempt list adds a lookup in an LPM trie to every packet. On this machine it cost between 3 and 22 ns, and repeated runs disagreed. An empty trie costs nothing measurable, because a lookup in an empty trie returns at once. A flag that skips the lookup when the list is empty was built and measured, and it gained nothing. It was removed.

Two changes were tried and rejected. Reading the cookie words with an unaligned eight-byte copy gave no gain (39 ns and 47 ns against 39 ns and 48 ns), because the compiler splits the load again, and it would have made the program depend on the byte order and the alignment rules of the host. The program therefore stays portable to the big-endian and strict-alignment architectures that `gslbd` also targets.

## 8. Limits

The filter does not stop everything. These limits are known.

1. A flood from many real networks that complete the cookie exchange is limited only by the per-network budget. Eviction weakens that budget (section 5.2).
2. IPv4 fragments and IPv6 packets with extension headers pass to the normal stack, which reassembles or parses them.
3. The capacity of the filter is the capacity of the receive queues. Past the rate at which a queue can run the program, packets are lost before the program sees them, and legitimate packets are lost with the others. This was observed on a veth pair with one queue.
4. One XDP program can be attached to an interface in a given mode. Another tool that attaches to the same interface conflicts with this one.
5. The unproven budget is per CPU (section 5.3).
6. The program does not walk IPv6 extension headers or IPv4 fragments, so a query sent behind a hop-by-hop header, or as the first fragment of a fragmented packet, passes without being counted or limited. The packet corpus fixes this behaviour. The same holds for a response sent as a first fragment.
7. The program polices every UDP packet to a policed port as a DNS query. If a DNS port is shared with another protocol, for example WireGuard on the port the filter polices, that traffic is counted and rate limited as DNS. The live test shows 43 WireGuard packets counted as DNS when the underlay filter polices 51820. Do not police a port that another service uses.
8. A server cookie is bound to the source address, and a query with a valid cookie still meets the per-network budget. A resolver in the same network as a flooding source (for example the same /24) shares the budget with it and loses queries, with or without a cookie. The live flood test uses a resolver in another network for that reason.
9. A query with a third VLAN tag, or with more than eight EDNS options before the cookie, is not walked and counts as unproven. The checksums of the IP and UDP headers are not verified.
10. A tunnel's software receive path has a per-CPU backlog before XDP runs. A flood that fills it loses legitimate packets, as a full receive ring does on a NIC (limit 3). The live flood test sends about 100000 queries per second, below that point.

## 9. Tests

| Claim | Test | Where it runs |
|---|---|---|
| The program passes the kernel verifier, on kernel 6.8 and 7.2 | the whole `internal/xdpfilter` suite | `make chaos`, and `scripts/xdp-remote.sh` on a real host |
| Per-network budget is exact and shared inside the prefix | `TestBudgetPerSourceNetwork`, `TestIPv6Prefix` | unit |
| All prefix lengths, both families | `TestPrefixMasks` | unit |
| Runts and responses are dropped, other traffic passes | `TestPassAndDropRules` | unit |
| A short first buffer is not dropped | `TestShortFirstBuffer` | unit |
| Exempt networks, and live changes of them | `TestPassAndDropRules`, `TestLiveUpdate` | unit |
| Cookie vectors of RFC 9018, appendix A | `TestCookieVectors` | unit |
| Forged and expired cookies are rejected | `TestCookieRejects` | unit |
| A name longer than 255 bytes is not proof | `TestQuestionNameBound` | unit |
| The previous secret is accepted, with a control | `TestPreviousSecret` | unit |
| The same through the daemon | `TestXDPCookieRotation` | E2E, privileged |
| Global budget, and that proven queries bypass it | `TestUnverifiedBudget`, `TestProvenStillMeetNetworkBudget` | unit |
| The global budget is per CPU | `TestUnverifiedBudgetIsPerCPU` | unit |
| Link layers, 802.1Q, 802.1ad, no link-layer header | `TestLinkLayers`, `TestL3VersionCheck` | unit |
| The retry without multi-buffer support | `TestLoadWithoutFrags`, `TestAttachRetriesWithoutFrags` | unit |
| Cost per path | `TestCostPerPacket` | unit |
| A single-network flood, generic and native mode | `TestXDPFloodFilter` | E2E, privileged |
| A flood from forged sources | `TestXDPSpoofedFlood` | E2E, privileged |
| Forged sources inside the local network | `TestChaosNeighborExhaustion` | E2E, privileged |
| Native attach on a real NIC, exact budget, clean detach | `scripts/xdp-remote.sh` | a real host (section 9.1) |
| 386 scapy packets in 26 groups, in L2 and L3 mode, exact verdict and counter | `TestScapyCorpus` | unit, needs scapy (skips without it) |
| The golden corpus is what the generator produces now | `TestScapyCorpusIsCurrent` | unit, needs scapy |
| Real tunnels carry the packets to the program as the table says | `TestXDPTunnelPackets` | E2E, privileged, needs scapy and wireguard-tools |
| A flood and a cookie flow through real tunnels | `TestXDPTunnelFlood` | E2E, privileged |

The corpus generator is `internal/xdpfilter/testdata/corpus.py`. Its expectations are written by hand, from the rules of RFC 9018 and this document, not read from the program. It checks its own cookie code against the vectors of RFC 9018 appendix A. After a change to it, run `make corpus` and commit the result. `TestScapyCorpusIsCurrent` fails while the golden file is stale. The live sender is `internal/xdpfilter/testdata/tunnel_send.py`.

`scripts/xdp-remote.sh` attaches the filter to a physical interface of a remote host. It uses the first free port, polices only that port, and runs `gslbd` under `timeout`. The kernel removes the attachment when the process exits, so the interface cannot be left filtered, even if the script or the connection is lost. Where the interface's address cannot be reached from the machine that runs the script, `XDP_SENDER=root@host2` sends the packets from a second host.

### 9.1 Physical NIC

`scripts/xdp-remote.sh` was run between two AWS instances in one placement group. The server was a `c6in.xlarge` (Xeon 8375C, 2 cores, 4 threads, `ena`, kernel 7.0), with the MTU at 3498 and 2 queues. This is a PCIe network device given to the instance, not `virtio`.

- The kernel reported a driver-mode attachment (`xdp`, not `xdpgeneric`).
- Of 15,000 queries sent at 3,000 per second, exactly 300 passed, which is the budget. The other 14,700 were dropped, 13,800 by the global budget and 900 by the per-network budget. No packet is unaccounted for.
- After the process exited, no program was attached.
- All 386 cases of the packet corpus gave the expected verdict on this kernel.

Cost per packet on this machine, by the method of section 7, in one run: not a DNS port 12 ns, per-network budget 50 ns, global budget 35 ns, valid IPv4 cookie 98 ns, valid IPv6 cookie 112 ns.

No flood was sent. AWS forbids flooding from its instances ([EC2 testing policy](https://aws.amazon.com/ec2/testing/)), and makes no exception for a target of one's own. The rate at which this NIC can drop a flood, and the loss before the program runs when a receive queue overflows, are therefore still not measured.

An OrbStack Ubuntu 24.04 VM named `scr` was used as a function check, not a capacity check. Kernel `7.3.7-orbstack`. The VM's `eth0` reports driver `veth`. `make chaos` passed there, including `TestXDPFloodFilter/native` on a veth pair inside the privileged container. On the VM's own `eth0`, gslbd attached in native mode (`ip -d link` showed `xdp`, not `xdpgeneric`) and in generic mode (`xdpgeneric`). After the process exited, `eth0` had no XDP program. What this run did not measure: line rate, a physical NIC, and receive-queue overflow on that interface.

### 9.2 Upgrades

An interface has room for one XDP program. Up to v0.4.0, a `SIGUSR2` upgrade detached the program of the old process before the new one attached its own. When a first program comes or the last one goes, a driver starts its queues again and loses what is in them. On `ena` that cost 10,600 queries for each upgrade at 200,000 per second, which is all traffic for 53 ms.

Now the old process hands its attachment to the new one, which replaces the program in it. The interface is never without a program and the queues go on. After the change, 15 upgrades with the filter and 5 with the bypass at the same rate lost nothing on `ena`. (Five more, right after the driver had been loaded, saw one gap of 73 ms. It did not come back and its cause is not known.) If the new process fails, the old one puts its own program back. When the interface or the mode has changed, the old attachment is removed first, and then the loss above occurs once. Tests, `TestXDPUpgrade`, `TestXDPBypass`, `TestAttachmentPassesOn`.

An upgrade from v0.4.0 or older still detaches. Going back to such a version by `SIGUSR2` fails while `xdp` is on, and the running process goes on. Restart instead.

## 10. The bypass

```yaml
xdp:
  interface: ens5
  mode: native
  queries_per_second: 1000
  bypass: true
```

### 10.1 What it does

A query that passes the filter goes to `gslbd` through an AF_XDP socket, and the reply goes back to the driver the same way. Both leave out the network stack of the kernel. The answers are the same, byte for byte, because the same code makes them (`TestXDPBypass`, `TestBypassFrames`).

It takes a query only if it is a plain one: UDP over IPv4 without options or over IPv6 without extension headers, not a fragment, on Ethernet without a VLAN tag, in one buffer, for the MAC address of the interface and an address and port on which `gslbd` listens (`TestBypassTakes`). Everything else takes the kernel's way, to the sockets that stay open as before. That includes TCP, other interfaces, and all queries while the bypass is not up. New addresses of the host are found within 30 seconds, and until then their queries take the kernel's way too.

The gain on a network card is in [measurements.md](measurements.md#4-v040-and-the-bypass-on-a-network-card).

### 10.2 What it needs

| Item | Requirement | Otherwise |
|---|---|---|
| Interface | Ethernet, MTU of 1500 or more. The `ena` driver of the kernel wants 3498 or less | `gslbd` does not start |
| | No VLAN interfaces on top of it. The network card takes the tag out of the packet, so the program cannot tell, and the replies would leave without a tag | `gslbd` does not start |
| | No bond. Its packets belong to the queues of the interfaces in it | `gslbd` does not start |
| `dns.max_udp_size` | 1452 or less, so that every reply fits one frame | The configuration is refused |
| Capabilities | Those of the filter, and CAP_NET_RAW. For the shared memory CAP_IPC_LOCK, or CAP_SYS_RESOURCE, or no limit on locked memory: `LimitMEMLOCK=infinity` in systemd, `--ulimit memlock=-1` in Docker | `gslbd` does not start, and says which |
| Memory | 16 MB for each receive queue, locked | |
| Queues | As many receive queues as CPUs, or half as many (section 10.4). `ena` gives XDP at most half of its queues | Queues are shared out over the readers. A receive queue without a send queue of the same number stays with the kernel |
| Zero-copy | A driver that supports it, and not `mode: generic`. The log line `xdp bypass on` says `zero_copy` | The kernel copies each packet, which still leaves out its network stack |

`ena` in Linux 7.0 has no zero-copy. The driver that Amazon publishes has it (measured with 3.0.0), for frames of one page. That is why a frame here is 4 KiB.

### 10.3 What changes for the operator

- **The firewall of the host does not see these queries.** Neither do connection tracking, `tcpdump` and the reverse path filter. The budget of the filter is what protects the server. Rules that drop DNS clients have to be on the network, or in `gslbd`.
- **Replies go to the MAC address that the query came from.** No route and no neighbour is looked up. Where queries and replies must take different routers, do not use it.
- **The server's own statistics about waiting have a gap.** `gslb.dns.queue.delay` and `dns.shed_after` know nothing about a query on this way, because the frame has no time of arrival. Up to 2,048 queries wait for each queue. More are dropped by the kernel and counted as `receive_ring` in `gslb.dns.dropped`.
- **An upgrade needs the queues free.** The old process gives them up first, and the kernel's sockets answer until the new one has them. A kernel with lazy RCU callbacks (`CONFIG_RCU_LAZY`) can take 10 seconds for that. No query is lost meanwhile (`TestXDPBypassQueueTaken`).
- **With zero-copy, an upgrade interrupts the card.** Amazon's driver starts all queues again for each AF_XDP socket that comes or goes. With 8 queues that is 16 times for each upgrade, and about 4% of all queries failed in a test with five upgrades in 14 seconds. Take the node out of the anycast first. Copy mode does not have this.
- **`/healthz` and the check before announcing anycast routes do not take this way.** They ask from the host itself, through the kernel. If the bypass stopped and the sockets did not, neither would see it. Watch the node from outside too.
- **Turning it on takes a restart or an upgrade.** A reload can turn it off, at once.
- **When it cannot come back after a failed upgrade,** the filter stays without it, and the log says so (`TestXDPBypassGone`). The kernel's sockets answer.

### 10.4 Interrupts

With a queue for each CPU, the CPU that takes the interrupt also answers. When the network card has only half as many queues for XDP as the host has CPUs, the other half would be idle. Then give each queue's interrupt to the second thread of the core whose first thread answers:

```sh
# 8 cores with threads 0 to 7 and 8 to 15, 8 queues: the reader of queue i runs on CPU i, its interrupt on i + 8
i=0; for q in $(awk '/ens5-/ {sub(":", "", $1); print $1}' /proc/interrupts); do
  echo $((i + 8)) > /proc/irq/$q/smp_affinity_list; i=$((i + 1)); done
```

On 8 cores this gave 21% more queries per second. On 4 cores, where every thread has a queue, it gave nothing. Set it after `gslbd` has started, because the driver forgets it when a first program comes, and stop `irqbalance`.

### 10.5 What was tried and left out

- **Polling for 50 µs before going to sleep,** as library operating systems like Demikernel do all the time. The median fell by 2 µs, of about 70, and the CPU time of an answer at 100,000 per second tripled.
- **Busy polling in the kernel** (`SO_PREFER_BUSY_POLL`) on the ordinary sockets. 4% to 6% fewer queries per second.
