# Measurements over a real network

What gslbd was measured at outside one machine, how, and what the numbers do
not show. Sections 1 to 5 were run on AWS in December 2026. The code is v0.3.0
with the signature cache fix of section 3, unless a table says otherwise. Section
6 and the end of section 3 are v0.4.0 on one machine, without a network. **v0.4.0 has
not been measured on a network card.**

| Question | Answer |
|---|---|
| Does failover take as long as `-check` says? | Yes for a dead backend. Recovery took longer than it said, which is now corrected (section 1) |
| Does a healthy backend go down as often as the model says? | Yes, within its error of 5% (section 2) |
| Can one client slow the server down for all? | Yes, in a signed zone with `affinity: client` and several answers, up to v0.3.0. Fixed, and newer code also puts everybody else first (section 3) |
| Is it as fast as other DNS servers? | v0.3.0 is faster than Knot DNS, slower than gdnsd, level with NSD on plain answers and slower on signed ones (section 4) |
| Does it scale with cores? | v0.3.0 does up to 5 cores. From 6 on the 8 queues of the NIC are the limit, and NSD passes it (section 5) |
| Is v0.4.0 faster than v0.3.0? | On loopback, yes, by 12% to 44%. Not measured on a NIC (section 6) |

## 1. Time to fail over

Three gslbd nodes on `t4g.small`, in Oregon, Frankfurt and Singapore, checked
250 backends in Virginia over the internet (round trips of 61, 91 and 220 ms),
with `interval: 2s, timeout: 1s, rise: 2, fall: 3`. Each backend was killed and
repaired at a random moment, 4 times by dropping its packets (`drop`) and 4
times by closing its port (`close`). `scripts/failover` was the backends, the
fault and the DNS client in one process, so every time comes from one clock. It
asked every node for every name every 25 ms and noted when the answer changed.

The prediction was written down before the run and has no fitted parameter
(`scripts/failover/model.py`). 12,000 changes were seen, none was missed.

| Fault | Event | Changes | Mean, s | Predicted | 99%, s | Predicted | Longest, s | KS distance | p |
|---|---|---|---|---|---|---|---|---|---|
| Packets dropped | down | 3,000 | 7.937 | 7.941 | 9.25 | 9.23 | 9.40 | 0.013 | 0.70 |
| Packets dropped | up again | 3,000 | 3.912 | 3.937 | 5.73 | 5.73 | 6.08 | 0.020 | 0.19 |
| Port closed | down | 3,000 | 5.312 | 5.313 | 6.75 | 6.79 | 7.25 | 0.015 | 0.54 |
| Port closed | up again | 3,000 | 3.501 | 3.500 | 5.02 | 4.99 | 5.30 | 0.010 | 0.95 |

No test rejects the prediction, before or after a correction for four tests.
The three nodes see the same fault, so the 3,000 are not fully independent.

- **`-check` promises 9.6 s for a dead backend.** The longest was 9.40 s.
- **`-check` promised 5.4 s for recovery, and that was wrong.** It left out the
  time of the probes themselves, two round trips each. The longest recovery was
  5.45 s seen from Oregon, 5.69 s from Frankfurt and 6.08 s from Singapore. It
  now counts each probe at its timeout and says 7.4 s.

## 2. False alarms

At the same time the same nodes checked backends that were healthy but lost 1%
of their probes, for 24.5 minutes. 450 ports lost them in bursts of 3 probes on
average (the Gilbert channel of `-check`). 450 ports lost everything from one
node for outages of 6 s on average, 1% of the time. 100 ports lost nothing.

| Loss | False downs | Predicted | Ratio | Each lasted |
|---|---|---|---|---|
| Bursts of probes | 1,249 | 1,306 | 0.96 ± 0.05 | 9.8 to 11.1 s, predicted 10.3 to 10.9 s |
| Outages in time | 985 | 1,026 | 0.96 ± 0.06 | 8.7 to 9.4 s, predicted 8.8 to 9.5 s |
| None | 0 | 0 | | |

Of the six counts, node by node, the one for bursts of probes from Singapore is
low (348 for 400, p = 0.009, 0.05 after a correction for six tests). The other
five are within 1.5 standard deviations.

`-check` said that a false down lasts 8 s. It left out that a lost probe takes its
timeout. It now says 10 s. It still does not know the round trip, so for a
far backend it predicts more false alarms than there are, here by 15%.

**On AWS, security groups drop health checks when there are too many.** The first
run was thrown away. All 1,000 healthy backends went down together, once a minute.
Every probe is a new connection, a security group tracks each one for about a
minute, and a `c7g.large` has room for about 151,000. 4,100 probes per second
need 250,000, and the rest was dropped without a trace on the host. The only sign
is `conntrack_allowance_exceeded` in `ethtool -S`. So for each host,

```math
\frac{\mathrm{checks} \times \mathrm{nodes}}{\mathrm{interval}} \times 60\,\mathrm{s} < \mathrm{room}
```

where the room is what `ethtool -S` shows as `conntrack_allowance_available` on an
idle host.

## 3. One client network at a time against a signed zone

A signed zone signs each different set of addresses once and keeps the
signature. With `affinity: client` and `max_answers: 4`, 100 backends make up to
3.9 million different sets, and one sender picks a new one with every query by
changing the EDNS Client Subnet it claims. Up to v0.3.0 all signing in a zone
waited for one lock, so every worker of the server ended up in that queue.

`scripts/dnsload -ecs -do` sent such queries to a Xeon 8375C (`c6in.4xlarge`),
the same six runs of 3 s for each version, in random order.

| Cores | v0.3.0 | Fixed |
|---|---|---|
| 1 | 14.5K signed answers/s | 20.0K |
| 4 | 17.6K | 72.1K |
| 8 | 18.9K | 137.4K |

What it does to everyone else. 100,000 ordinary queries per second for another
name in the zone, alone and then next to such queries.

| Cores | Next to them | Version | Ordinary queries lost | Median | 99% |
|---|---|---|---|---|---|
| 4 | nothing | both | 0% | 0.1 ms | 0.2 ms |
| 4 | 40,000/s | v0.3.0 | **51%** | 814 ms | 1,007 ms |
| 4 | 40,000/s | Fixed | **0%** | 0.2 ms | 1.3 ms |
| 8 | 80,000/s | v0.3.0 | **69%** | 914 ms | 1,023 ms |
| 8 | 80,000/s | Fixed | **0%** | 0.2 ms | 1.2 ms |

Now a signature is made with no lock, and the table keeps at most four
signatures for each of its slots and starts again when it is full, so its
memory and its chains stay short. An answer that needs one still costs about 55 µs of a core.
Such queries can still use up the CPU, at about 17,000/s for each core, which is
15 times fewer than ordinary ones. `rate_limit` does not prevent it, because it
judges an answer after it is signed. The XDP filter does, because it drops the
query. Without `affinity: client`, or with one answer, a domain has at
most as many sets as backends, and this does not arise.

`TestAddrSigsAreNotSerialised` and `TestSigTableStaysShort` keep it so, and
`TestDNSSECManyAnswerSets` drives the real binary.

**Everybody else goes first.** With the lock gone there was still one line for all.
A signature costs over 100 times as much as an ordinary answer, so whoever
stands behind a few hundred of them waits for them. Now a query that needs a new
signature is put aside, and each thread makes one between two batches of ordinary
queries. An ordinary query waits for one signature at most on its thread. On loopback
with 4 server CPUs (Apple M-series, a Linux VM), 100,000 ordinary queries per second,
medians of three runs of 3 s:

| Next to them | One line, median | 99% | Two lines, median | 99% |
|---|---|---|---|---|
| nothing | 0.2 ms | 3.3 ms | 0.3 ms | 3.3 ms |
| 80,000 new signatures/s | 0.2 ms | 26.7 ms | 0.1 ms | 3.6 ms |
| as many as the server can make | **19.4 ms** | 34.6 ms | **0.1 ms** | 4.1 ms |

- The price is paid by those who ask for signatures. The server makes 14% fewer
  (87,000/s, before 101,000/s), because it looks at its sockets after each.
- The 3.3 ms belong to the load generator and the VM, which are there with no load too.
- 1,024 queries can wait. More are dropped and counted
  (`gslb.dns.dropped`, reason `signing`). In the last row that was 0.4% of those
  that need a signature, and none of the others.
- Those who need a new signature share the line. Next to one client that asks for
  100,000/s on 2 CPUs, 49% of what others asked for was dropped.
- Their signatures also have a table of their own, so they cannot push out the ones
  everybody uses.
- TCP connections make them one at a time, else they were a way around the line. Next to
  25 busy connections on 2 CPUs, 99% of the ordinary answers came within 6 ms, and
  within 17 ms before.

This is not preemption. Shinjuku (NSDI 2019) interrupts a long request every 5 µs, for
which it needs the processor's virtualization and a kernel module, and it has
to, because it cannot tell which requests are long. Here the server knows before it
starts, and then keeping them apart is enough (Perséphone, SOSP 2021).
`TestSigningWaits` stops the server, sends 300 queries that need signatures and then
an ordinary one. It is answered after 4 signatures. In one line it was after all 300.

## 4. Against gdnsd, Knot DNS and NSD

The packages of Ubuntu 24.04 (gdnsd 3.8.2, Knot DNS 3.3.4, NSD 4.8.0) and gslbd
on the same `c6in.4xlarge` (Xeon 8375C, `ena`, kernel 7.0), with the rest of its
cores taken offline. All four served the same 1,000 names over ordinary sockets,
with one thread for each CPU, no rate limit and minimal answers. Knot and NSD
had the zone signed in advance with the same key. gdnsd cannot sign. gdnsd and
gslbd are the two that choose an address by weight and health.

Four `c7a.2xlarge` in the same placement group ran dnsperf. Ten rounds of 3 s
runs, every pair of server and question once in each round, in a new random
order. Queries per second, the ratio to gslbd, and the 95% interval of the
ratio. No query was lost.

| 1 core | gslbd | gdnsd | Knot DNS | NSD |
|---|---|---|---|---|
| A record | 267K | 304K (1.14x ± 0.01) | 239K (0.89x ± 0.01) | 271K (1.01x ± 0.01) |
| Missing name | 267K | 287K (1.08x ± 0.01) | 222K (0.83x ± 0.01) | 258K (0.97x ± 0.01) |
| One of 3 by weight | 264K | 289K (1.09x ± 0.02) | - | - |
| A record, signed | 243K | - | 214K (0.88x ± 0.01) | 257K (1.06x ± 0.01) |
| Missing name, signed | 202K | - | 177K (0.87x ± 0.00) | 237K (1.17x ± 0.01) |

| 4 cores | gslbd | gdnsd | Knot DNS | NSD |
|---|---|---|---|---|
| A record | 1239K | 1409K (1.14x ± 0.03) | 1148K (0.93x ± 0.02) | 1233K (0.99x ± 0.02) |
| Missing name | 1241K | 1354K (1.09x ± 0.02) | 1080K (0.87x ± 0.02) | 1188K (0.96x ± 0.02) |
| One of 3 by weight | 1228K | 1361K (1.11x ± 0.02) | - | - |
| A record, signed | 1146K | - | 1033K (0.90x ± 0.02) | 1182K (1.03x ± 0.02) |
| Missing name, signed | 948K | - | 845K (0.89x ± 0.02) | 1081K (1.14x ± 0.03) |

- **gdnsd is faster than gslbd** by 8% to 14%, on every question it can answer.
- **gslbd is faster than Knot DNS** by 8% to 20%.
- **NSD and gslbd are level on a plain A record.** gslbd is 3% to 5% faster on
  a plain missing name. NSD is 3% to 6% faster on a signed address and 14% to
  17% faster on a signed missing name.
- Signed answers have the same size in all three, except for missing names,
  where gslbd's are 11 bytes longer.

Latency on one core, with `scripts/dnsload` at a fixed rate, from the moment each
query was due. Medians of six runs of 3 s.

| Load | | gslbd | gdnsd | Knot DNS | NSD |
|---|---|---|---|---|---|
| Half of what each can do | median | 118 µs | 106 µs | 113 µs | 110 µs |
| | 99% | 352 µs | 250 µs | 375 µs | 272 µs |
| 190,000/s for all | median | 133 µs | 111 µs | 138 µs | 118 µs |
| | 99% | 6.1 ms | 2.2 ms | 11.3 ms | 5.4 ms |

At 190,000/s, 62% to 80% of what one core can do, the 99% of one run and the
next differed by up to 8 times (3.3 to 27 ms for gslbd). The kernel spreads the
sockets of the clients over the two threads by a hash, unevenly, and the fuller
thread queues. These runs do not rank the servers. They say to keep
a node at half its capacity.

## 5. One to eight cores

The same hosts, A records, each core with its two threads. gslbd ran 10 times at
each point and the others 4 times, half of them in a second pass, with the
number of cores in random order. Thousands of queries per second.

| Cores | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| gslbd | 267 | 572 | 907 | 1,229 | 1,535 | 1,735 | 1,836 | 1,715 |
| for each core | 267 | 286 | 302 | 307 | 307 | 289 | 262 | 214 |
| gdnsd | 302 | 681 | 999 | 1,397 | 1,630 | 1,788 | 1,979 | 2,125 |
| Knot DNS | 240 | 539 | 832 | 1,090 | 1,315 | 1,493 | 1,658 | 1,745 |
| NSD | 269 | 586 | 856 | 1,241 | 1,394 | 1,555 | 1,731 | 1,923 |

The standard deviation of the runs was 0.6% to 1.9% for gslbd, except 4.2% at 7
cores, and up to 6.5% for the others.

- **Up to 5 cores it scales at least linearly.** A single core does less than its
  share, for all four servers. The likely reason is that everything else on the
  host shares that core. It was not looked into.
- **From 6 cores on, the CPUs that take the NIC's interrupts are the limit.**
  This `ena` has 8 queues and not more. At 8 cores the 8 CPUs that take the
  interrupts are 95% to 100% busy and their 8 siblings 66% to 74%. No AWS
  allowance was exceeded.
- **At 8 cores gslbd is behind gdnsd and NSD,** level with Knot DNS, and no faster
  than on 7. After another restart it did 1,850, probably because the kernel spread
  the clients differently over the workers. With each sibling taking over a part
  of the kernel's work (RPS) it did 1,910, and with all CPUs doing so 1,720.
- The Universal Scalability Law does not describe this. Fitted to these points it
  misses them by 9% on average, because the limit is a queue and not contention.
  So nothing here says what 64 cores do.

What would help is to have the CPU that received a packet also answer it. That is
now built (section 6). At 8 cores 16% of the CPU was idle, so it can gain at most
about 1.2x there.

## 6. v0.4.0 against v0.3.0, on loopback

Since v0.4.0 gslbd waits for packets in its own threads, one pinned to each CPU. A
small BPF program gives each packet to the thread of the CPU that received it, and
a thread with nothing to do takes packets from one that is behind.

**No network card was involved, so this says nothing about the rate of a real one.**
dnsperf ran on the same machine (a virtual machine with 10 ARM cores, kernel
7.3), on other CPUs than the server. `scripts/compare/loopback.py` told the kernel
which CPUs take the packets, as the queues of a card would. Both binaries were built
from their tags. Seven runs of 1 s for each, in random order. Medians in thousands
of queries per second, with 4,000 queries waiting at any time and with 256.

| Server CPUs | Packets arrive on | Clients | v0.3.0, 4,000 waiting | v0.4.0 | Ratio | v0.3.0, 256 waiting | v0.4.0 | Ratio |
|---|---|---|---|---|---|---|---|---|
| 2 | both | 1,000 | 859 | 1,162 | 1.35x | 768 | 1,047 | 1.36x |
| 2 | one of them | 1,000 | 951 | 1,371 | 1.44x | 735 | 980 | 1.33x |
| 2 | two other CPUs | 1,000 | 1,163 | 1,675 | 1.44x | 784 | 918 | 1.17x |
| 4 | all four | 1,000 | 1,040 | 1,387 | 1.33x | 688 | 975 | 1.42x |
| 4 | two of them | 1,000 | 1,250 | 1,682 | 1.35x | 829 | 925 | 1.12x |
| 4 | two of them | 8 | - | - | - | 1,210 | 1,443 | 1.19x |

- **The rate rises more than the cost falls.** The CPU time of a query went from 19%
  less to 3% more with 4,000 waiting, and from 8% less to 42% more with 256. Most of the
  gain is that CPUs no longer stand idle or wait for each other. On a card that
  keeps every CPU busy, less of it may be left.
- **The runs differ widely,** by up to half with 256 waiting. A small difference means nothing.
- **At 30,000 and 200,000 queries per second the cost is the same,** within 8%. At 1,000 the
  clock of the kernel is too coarse to tell.
- Neither version lost a query. The last row has no value with 4,000 waiting, because
  the eight client sockets were too small for that and dropped answers.

**It does not rank different servers.** gdnsd 3.8.2 ran next to them. With 4,000 waiting
it lost almost that many in every run, because its socket buffers are small, and
a lost query keeps its place for a second. That measures the buffer and not the
server. With 256 waiting it lost 0.01% at most, and v0.3.0 was between 11% slower and 18%
faster than gdnsd, where on a NIC it was 7% to 12% slower every time. So section 4 is
the only comparison with other servers, and it is about v0.3.0.

## 7. Not shown

- **A flood.** AWS forbids them, even at one's own hosts. Every load here waits for
  answers or keeps a fixed, moderate rate.
- **Kernel bypass.** Knot DNS and NSD can answer through AF_XDP, which is several times
  faster than any figure here. They ran on ordinary sockets, as gslbd does.
- **The best settings of the others.** They are the packages of Ubuntu 24.04 with
  one thread for each CPU, no rate limit and minimal answers. Their authors would
  know more.
- **Other hardware.** One CPU type, one NIC, one cloud, one day.

## 8. Repeat it

```sh
go build -o . ./cmd/gslbd ./scripts/failover ./scripts/dnsload

# 1 and 2. On the backend host, as root:
./failover -mode serve -ports 20000-23499 -lossy 21000-21999 -loss .01 -burst 3 &
./failover -mode bursts -ports 22000-22449 -sources NODE,NODE -outage 6s -share .01 -dur 25m &
./failover -mode kill -nodes NODE:53,NODE:53 -ports 20000-20249 -fault drop > kill.json
scripts/failover/model.py timing kill.json

# 3. From another host than the server:
./dnsload -addr SERVER:53 -name big.example.test -ecs -do

# 4 and 5. servers.sh and gslbd go to root@SERVER:compare/, then "servers.sh setup" there.
scripts/compare/run.py --server root@SERVER --target ADDR --clients root@A,root@B compare --cores 1
scripts/compare/run.py --server root@SERVER --target ADDR --clients root@A,root@B scale --max 8

# 6. On an idle Linux host with dnsperf, as root, with --inflight 4000 and 256:
scripts/compare/loopback.py --cpus 4 --arrive 0,1 v0.3.0=./gslbd-v0.3.0 v0.4.0=./gslbd
```

`scripts/failover/main.go` says which names the nodes need. Raise `ulimit -n`
for all of them.
