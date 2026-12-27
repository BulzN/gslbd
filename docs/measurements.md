# Measurements over a real network

What gslbd was measured at outside one machine, how, and what the numbers do
not show. All of it was run in December 2026, on AWS unless a section says otherwise.
Sections 1 to 3 are about v0.3.0 and the code just after it, section 4 about v0.3.0, v0.4.0
and the code after it with the bypass.

| Question | Answer |
|---|---|
| Does failover take as long as `-check` says? | Yes for a dead backend. Recovery took longer than it said, which is now corrected (section 1) |
| Does a healthy backend go down as often as the model says? | Yes, within its error of 5% (section 2) |
| Can one client slow the server down for all? | Yes, in a signed zone with `affinity: client` and several answers, up to v0.3.0. Fixed, and newer code also puts everybody else first (section 3) |
| Is it as fast as other DNS servers? | v0.4.0 is level with gdnsd on 1 to 4 cores and 10% faster on 8. It is faster than Knot DNS and NSD, except for signed denials, where NSD is faster (section 4) |
| Does going around the kernel's network stack help? | It doubles the rate of a core, and with zero-copy it gives four times as much. Latency hardly changes (section 4) |
| Does it scale with cores? | v0.4.0 does 7.1 times as much on 8 cores as on one. The bypass is limited by the 8 queues that the card gives it (section 4) |
| Is v0.4.0 faster than v0.3.0? | Yes, by 10% to 59% on a network card and 12% to 44% on loopback (sections 4 and 5) |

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

## 4. v0.4.0 and the bypass on a network card

### 4.1 Setup

- **Server:** `c6in.4xlarge` (Xeon 8375C, 8 cores, 16 threads), `ena` with 16 queues, Linux 7.0, MTU 1500.
- **Clients:** four `m7i.2xlarge` in the same placement group with dnsperf, 8 threads and 64 sockets each.
- **Servers:** gdnsd 3.8.2, Knot DNS 3.3.4 and NSD 4.8.0 from Ubuntu 24.04, gslbd v0.3.0 and v0.4.0 built from their
  tags, and the code after v0.4.0 with `xdp.bypass`. The same 1,000 names, one thread for each CPU, no rate limit,
  minimal answers, 4 MB of socket buffer. Knot DNS and NSD had the zone signed in advance with the same key.
- **Cores:** all others are offline. Each CPU has one receive queue, and takes its interrupts. With XDP, `ena` gives at most 8.
- **Runs:** 3 s each, three rounds, all combinations in a new random order each time, one server at a time.
  1,000 queries open on each client. CPU time is that of the whole host.
- **Not measured again:** after this campaign the bypass got two changes from a review. The XDP program also compares the
  MAC address, which is three comparisons of 16 bits for each packet, and in an upgrade the sockets are closed only
  when the last replies have left.

An earlier campaign compared v0.3.0 with the same servers on a card with 8 queues. This one replaces it. Its tables are in
[the v0.4.0 version of this file](https://github.com/BulzN/gslbd/blob/v0.4.0/docs/measurements.md).

### 4.2 One to eight cores

Thousands of answers per second for A records, and the standard deviation.

| | 1 core | 2 cores | 4 cores | 8 cores |
|---|---|---|---|---|
| gslbd, bypass | 854 ± 0.4% | 1,559 ± 1.9% | 2,771 ± 8.3% | 3,847 ± 0.9% |
| gslbd, bypass, interrupts on the second threads | | | 2,659 ± 1.8% | 4,670 ± 3.7% |
| Knot DNS, XDP | 697 ± 0.4% | 1,323 ± 1.5% | 2,302 ± 0.9% | 3,816 ± 5.5% |
| gslbd v0.4.0 | 408 ± 0.1% | 773 ± 0.5% | 1,481 ± 1.0% | 2,893 ± 0.3% |
| gslbd v0.4.0, XDP filter | 401 ± 0.4% | | 1,442 ± 1.9% | |
| gdnsd | 417 ± 3.7% | 770 ± 2.3% | 1,422 ± 2.0% | 2,624 ± 2.9% |
| gslbd, busy polling | 391 ± 0.2% | | 1,391 ± 0.6% | |
| NSD | 377 ± 0.3% | 682 ± 2.6% | 1,248 ± 2.5% | 2,222 ± 3.8% |
| gslbd v0.3.0 | 371 ± 0.5% | 672 ± 0.7% | 1,268 ± 1.9% | 1,820 ± 1.4% |
| Knot DNS | 337 ± 0.3% | 617 ± 1.7% | 1,125 ± 0.7% | 2,050 ± 3.1% |

CPU time for one answer, in ns:

| | 1 core | 2 cores | 4 cores | 8 cores | CPUs busy, of 16 |
|---|---|---|---|---|---|
| gslbd, bypass | 2,352 | 2,552 | 2,809 | 1,939 | 7.5 |
| gslbd, bypass, interrupts on the second threads | | | 2,955 | 1,552 | 7.2 |
| Knot DNS, XDP | 2,881 | 3,025 | 3,307 | 1,975 | 7.5 |
| gslbd v0.4.0 | 4,932 | 5,207 | 5,423 | 5,553 | 16 |
| gdnsd | 4,767 | 5,189 | 5,584 | 5,874 | 15.4 |
| NSD | 5,328 | 5,862 | 6,364 | 6,914 | 15.4 |
| gslbd v0.3.0 | 5,409 | 5,658 | 5,981 | 8,331 | 15.2 |
| Knot DNS | 5,973 | 6,473 | 7,047 | 7,527 | 15.4 |

- **Ratio to gdnsd,** with the 95% interval: v0.4.0 0.98 [0.89, 1.07], 1.00 [0.95, 1.06], 1.04 [0.98, 1.10] and 1.10 [1.02, 1.19] on
  1, 2, 4 and 8 cores. Only the last one is beyond the noise of three runs.
- **v0.3.0 did not scale past 4 cores, v0.4.0 does.** What changed is that the CPU that receives a packet answers it.
- **On 8 cores a server with XDP has 8 queues for 16 threads,** and half of them have nothing to do. If they take the interrupts, the rate rises by
  21%. More than about 4.8 million per second the clients have not been able to send in any run.
- **Queries were lost where the ring was full.** With 4,000 queries open on the two queues of one core, the bypass lost 0.15% and Knot DNS with XDP
  0.2%, because each ring holds 2,048. gslbd counts them as `receive_ring`. gdnsd, Knot DNS and NSD lost some at one core too. v0.4.0 lost none anywhere.
- No AWS allowance was exceeded.

### 4.3 Kinds of questions

One core, 500 queries open on each client, three rounds in a campaign of its own. Thousands of answers per second, with a standard deviation below 3%.

| | A record | Missing name | One of 3 by weight | Signed A | Signed denial |
|---|---|---|---|---|---|
| gslbd, bypass | 845 | 843 | 830 | 677 | 443 |
| Knot DNS, XDP | 704 | 601 | | 567 | 384 |
| gdnsd | 427 | 402 | 404 | | |
| gslbd v0.4.0 | 409 | 408 | 406 | 367 | 295 |
| NSD | 379 | 358 | | 358 | 326 |
| Knot DNS | 338 | 313 | | 299 | 237 |

gdnsd cannot sign, and Knot DNS and NSD do not choose by weight.

### 4.4 Latency

Four cores, dnsperf at a fixed rate, three runs of 3 s, medians of the percentiles in µs.

| Rate | | 50% | 90% | 99% | 99.9% | CPU per answer |
|---|---|---|---|---|---|---|
| 100,000/s | gslbd, bypass | 69 | 99 | 139 | 187 | 11.5 µs |
| | gslbd, bypass, polls 50 µs before sleeping | 67 | 99 | 139 | 191 | 34.1 µs |
| | Knot DNS, XDP | 73 | 101 | 147 | 219 | 12.0 µs |
| | gslbd v0.4.0 | 73 | 103 | 127 | 155 | 14.6 µs |
| | gdnsd | 75 | 105 | 135 | 151 | 14.9 µs |
| 500,000/s | gslbd, bypass | 109 | 151 | 367 | 2,943 | 5.2 µs |
| | gslbd, bypass, polls 50 µs before sleeping | 107 | 151 | 235 | 2,879 | 10.0 µs |
| | Knot DNS, XDP | 111 | 155 | 495 | 3,071 | 5.3 µs |
| | gslbd v0.4.0 | 115 | 155 | 351 | 3,007 | 7.7 µs |
| | gdnsd | 119 | 159 | 527 | 3,007 | 8.8 µs |
| 1,000,000/s | gslbd, bypass | 117 | 251 | 2,623 | 3,519 | 3.9 µs |
| | gslbd, bypass, polls 50 µs before sleeping | 117 | 303 | 2,687 | 3,519 | 5.6 µs |
| | Knot DNS, XDP | 123 | 251 | 2,687 | 3,519 | 4.3 µs |
| | gslbd v0.4.0 | 135 | 327 | 2,687 | 3,583 | 6.4 µs |
| | gdnsd | 135 | 607 | 3,071 | 4,991 | 6.6 µs |

The 3 ms at the end of the distribution are in all of them from 500,000/s on. They are the bursts of the clients and say nothing about a server.

### 4.5 Zero-copy

The `ena` driver of Linux 7.0 copies each packet for AF_XDP. Amazon publishes a driver (3.0.0 was used) that lets the card write into the shared memory. The same hosts
with that driver, three rounds:

| | 1 core | 4 cores | 8 cores | CPU per answer, 1 core | CPUs busy on 8 cores |
|---|---|---|---|---|---|
| gslbd, bypass | 1,632 ± 0.3% | 4,846 ± 1.4% | 4,802 ± 0.9% | 1,231 ns | 5.2 of 16 |
| gslbd, bypass, interrupts on the second threads | | | 4,858 ± 1.2% | | 5.0 of 16 |
| Knot DNS, XDP | 841 ± 0.8% | 2,900 ± 2.9% | 4,646 ± 1.9% | 2,390 ns | 7.0 of 16 |
| gslbd v0.4.0 | 408 ± 0.5% | 1,466 ± 1.0% | 2,872 ± 0.5% | 4,928 ns | 16 of 16 |
| gdnsd | 426 ± 0.3% | 1,392 ± 3.4% | 2,622 ± 5.9% | 4,716 ns | 15.3 of 16 |

The clients are the limit at 4.8 million. Latency at 500,000/s: median 97 µs, 90% 135 µs. At 1,000,000/s: 99 µs and 287 µs.

### 4.6 Upgrades under load

200,000 queries per second on 4 cores, five `SIGUSR2` upgrades in 14 s.

| | Queries lost in five upgrades | |
|---|---|---|
| Without XDP | 0 of 2.8 million | |
| XDP filter, as in v0.4.0 | 52,964 | 53 ms of all traffic for each upgrade |
| Bypass, before the change below | 53,536 | |
| XDP filter, the program is passed on | 0, 0 and 14,573 | |
| Bypass, the program is passed on | 0 | |
| XDP filter, passed on, Amazon's driver | 0 | |
| Bypass with zero-copy, passed on, Amazon's driver | 99,573, 4% | The driver restarts all queues for each AF_XDP socket |

The 14,573 were lost in one gap of 73 ms, in the first run after the driver had been loaded again. It did not come back in two more runs. Its cause is not known.

## 5. v0.4.0 against v0.3.0, on loopback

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
server. Section 4 is the comparison.

## 6. Not shown

- **A flood.** AWS forbids them, even at one's own hosts. Every load here waits for
  answers or keeps a fixed, moderate rate.
- **More than 8 cores,** or what the bypass does when the clients can send more than 4.8 million queries per second.
- **The best settings of the others.** They are the packages of Ubuntu 24.04 with
  one thread for each CPU, no rate limit and minimal answers. Their authors would
  know more.
- **Other hardware.** One CPU type, one NIC, one cloud, one day.

## 7. Repeat it

```sh
go build -o . ./cmd/gslbd ./scripts/failover ./scripts/dnsload

# 1 and 2. On the backend host, as root:
./failover -mode serve -ports 20000-23499 -lossy 21000-21999 -loss .01 -burst 3 &
./failover -mode bursts -ports 22000-22449 -sources NODE,NODE -outage 6s -share .01 -dur 25m &
./failover -mode kill -nodes NODE:53,NODE:53 -ports 20000-20249 -fault drop > kill.json
scripts/failover/model.py timing kill.json

# 3. From another host than the server:
./dnsload -addr SERVER:53 -name big.example.test -ecs -do

# 4. servers.sh and gslbd (after "make bpf") go to root@SERVER:compare/, then "servers.sh setup" there.
# The clients need dnsperf. "gslbd-bypass" is the binary gslbd with the bypass on.
R="scripts/compare/run.py --server root@SERVER --target ADDR --clients root@A,root@B"
$R --out scale.jsonl --servers gslbd,gslbd-bypass,gdnsd,knot,knot-xdp,nsd --cores 1,2,4,8 --work a --rounds 3 --open 1000
$R --out scale.jsonl --servers gslbd-bypass --cores 8 --work a --rounds 3 --open 1000 --env IRQ_SHIFT=8 --suffix +shift
$R --out kinds.jsonl --servers gslbd,gslbd-bypass,gdnsd,knot,knot-xdp,nsd --cores 1 --rounds 3
$R --out latency.jsonl --servers gslbd,gslbd-bypass,gdnsd,knot-xdp --cores 4 --work "" --rates 100000,500000,1000000 --rounds 3
scripts/compare/run.py --out scale.jsonl   # prints the table

# 5. On an idle Linux host with dnsperf, as root, with --inflight 4000 and 256:
scripts/compare/loopback.py --cpus 4 --arrive 0,1 v0.3.0=./gslbd-v0.3.0 v0.4.0=./gslbd
```

`scripts/failover/main.go` says which names the nodes need. Raise `ulimit -n`
for all of them.
