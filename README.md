# gslbd

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18883/badge)](https://www.bestpractices.dev/projects/18883/passing)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/18883/baseline)](https://www.bestpractices.dev/projects/18883/baseline-1)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/BulzN/gslbd/badge)](https://scorecard.dev/viewer/?uri=github.com/BulzN/gslbd)

**An authoritative DNS server that answers with the backends that are up.** It checks them, chooses among them by weight, place or client, and signs the answer. To run it, go to
[chapter 14](#14-operation).

## Abstract

Global server load balancing answers a DNS query with the address of a site that works. The server that does it must judge backends from observations that can be wrong, answer at the rate of an attack, and not
become a weapon itself. This text describes such a server, the reasons for its design, and the measurements that support or contradict them.

Its health checks state their speed and their false alarms in advance. Over the internet, 12,000 state changes followed the prediction, with a longest failover of 9.40 s where 9.6 s were promised. Its answer path
allocates no memory and takes no lock. On a network card and 8 cores it gives 2.9 million answers per second through the kernel's sockets, 10% more than gdnsd and 30% more than NSD. Around the kernel's network stack, one core gives
854,000 instead of 408,000, and 1.63 million when the network card can write into shared memory. That multiplies the rate, but takes only a few microseconds off the time of an answer. Two further ideas from the literature, polling before
sleeping and polling in the kernel, did not pay off here.

What is not shown: more than 8 cores, other network cards, a flood at line rate, and a review by anybody else.

This is a personal project. Copyright (C) 2026 BulzN. A copy that is passed on has to keep that notice ([License](#license)).

## Contents

**Part I. Foundations**

- [1. Introduction](#1-introduction)
- [2. Related work](#2-related-work)

**Part II. Design**

- [3. Architecture](#3-architecture)
- [4. Choosing a backend](#4-choosing-a-backend)
- [5. Detecting failure](#5-detecting-failure)
- [6. The path of a packet](#6-the-path-of-a-packet)
- [7. Defence](#7-defence)
- [8. Telemetry](#8-telemetry)

**Part III. Evidence**

- [9. Method](#9-method)
- [10. Results](#10-results)
- [11. Verification](#11-verification)
- [12. Capacity](#12-capacity)
- [13. Discussion](#13-discussion)

**Part IV. Operation**

- [14. Operation](#14-operation)
- [15. Releases](#15-releases)

**Appendices**

- [Appendix A. What it does](#appendix-a-what-it-does)
- [Appendix B. Metrics](#appendix-b-metrics)
- [Appendix C. The repository](#appendix-c-the-repository)
- [Appendix D. Where the code came from](#appendix-d-where-the-code-came-from)

- [References](#references)
- [License](#license)

# Part I. Foundations

## 1. Introduction

### 1.1 The problem

A resolver asks for a name. Behind that name sit several backends, in one site
or in several. Some of them fail. Some fail only for part of their traffic. The
path from the DNS server to a backend can fail while the backend itself is well.
Clients cache and resolvers cache, so an answer that was right a few seconds ago
can still send traffic to a machine that is gone.

The same server is also a reflector. A forged query can make it send a larger
answer to a victim, and a flood of queries can fill the socket buffers and starve
the queries that matter.

### 1.2 The questions

This work asks four questions, and each has a chapter that answers it.

1. **Correctness under failure.** Which backends may be answered, given that every
   observation of them can be wrong? (Chapters 4 and 5.)
2. **Cost.** What does one answer cost, where is that cost, and what is the least
   it can be on an ordinary Linux host? (Chapters 6 and 10.)
3. **Abuse.** What can a stranger do to the server, and to others through it?
   (Chapter 7.)
4. **Evidence.** How can somebody else check the answers to the first three?
   (Chapters 9 and 11.)

### 1.3 What is new here, and what is not

The mathematics is older than this program, and most of the ideas about how to
run it come from other servers. Chapter 2 names them. What this work adds:

- a weighted rendezvous choice in integers only, so that every node on every
  processor gives a client the same answer (section 4.4);
- health checks whose false alarms are stated in advance, also for loss that comes in
  bursts, and tested against the exact solution of the model (section 5.2);
- a packet path in Go that keeps a packet on the CPU that received it, lets an idle
  CPU help, keeps new signatures out of the way of all other answers, and can
  leave out the kernel's network stack (chapter 6);
- measurements of all of it against gdnsd, Knot DNS and NSD on the same hosts, with
  the scripts to repeat them, and with the cases where another server is better
  (chapter 10).

### 1.4 Terms

| Term | Meaning here |
|---|---|
| Backend | One address that may be in an answer |
| Domain | A name whose answer is chosen among backends |
| Probe | One health check of one backend |
| Down | A verdict of the detector, not a fact about the backend |
| Fail open | To answer all backends when none is up, because no answer is worse |
| Reader | A thread that takes queries from one socket or NIC queue and answers them |
| Loopback | Measured with client and server on one host, without a network card |
| NIC | Measured between hosts, over a network card |
| q/s | Queries answered per second. K is a thousand, M a million |

### 1.5 How to read this

To run the server, go to [chapter 14](#14-operation). To decide whether to trust it, read
chapters 9 to 12. Every number says where it was measured. A claim that nobody has tested
says so. Numbers in square brackets are [references](#references).

## 2. Related work

### 2.1 DNS servers

BIND, NSD and Knot DNS answer from zone files. BIND's response rate limiting
showed how a server can refuse to be a reflector without refusing a real client
[[1]]. gdnsd treats global load balancing as a DNS problem of its own, with an up
threshold, geographic maps and a state that an operator can set. Its next version
leaves monitoring to somebody else. Route 53 keeps an endpoint until fewer than about 18% of
its checkers find it healthy, so that one network partition cannot withdraw a name
[[2]]. k8gb takes health from the readiness of Kubernetes pods. OpenGSLB solves
the same problem as gslbd, and allocates memory 64 times for each query (section 10.1).

### 2.2 Load balancers

HAProxy, NGINX and Vinyl Cache see the connections, so they can count them and
learn from errors. A DNS server sees a question, gives an answer, and never hears
what became of it. What carries over is how an operator treats a backend that is
half dead: drain it, bring it back slowly, probe it faster while it is in doubt,
and look at what it says and not only whether it answers.

Maglev [[3]], katran and glb-director move packets and must keep a connection
on its backend. Google's book on site reliability [[4], [5]] describes the
two layers above and below: DNS between datacenters, and subsetting and weighted
round robin inside one.

### 2.3 Detecting failure

Chen, Toueg and Aguilera define what a failure detector promises: how fast it finds
a failure, and how often it is wrong [[6]]. Accrual detectors [[7]], SWIM [[8]]
and Lifeguard [[9]] judge heartbeats between members of a group. gslbd asks
backends that know nothing about it, so it needs the statistics of lost probes:
Page's test for a change [[10]], with Lorden's bound [[11]] and Moustakides'
proof that nothing finds a change faster at the same rate of false alarms
[[12]], and the Gilbert channel for loss that comes in bursts [[13], [14], [15]].
Huang and others named the failure that a simple check does not see, gray
failure [[16]].

### 2.4 The path of a packet

For a small packet the network stack costs far more than the program behind it.
There are three ways to deal with that.

**Use the stack better.** Receive many packets with one system call [[17]], keep a packet
on the CPU that received it [[18]], and let idle CPUs steal work [[19]].
Cai and Karsten found that much of the advantage of kernel bypass comes from the
missing interrupts and not from the missing stack. By keeping interrupts away from a busy
application they got up to 45% more throughput out of the unchanged Linux stack
[[20]]. Section 10.4 tries this for DNS.

**Go around it, but keep the kernel.** XDP runs a small program in the driver, before
the kernel has allocated anything [[21]]. Through AF_XDP such a program hands packets
to a process, and everything else goes on to the kernel. Knot DNS [[22], [23]], dnsdist
[[24]] and NSD [[25]] have done this. Answering inside the XDP program
itself has been tried by NLnet Labs and was limited by how much room drivers leave
behind a packet [[26]].

**Replace it.** With DPDK a process owns the network card, polls it all the time, and
brings its own network stack. The library operating systems build on this. Shinjuku [[27]]
and Perséphone [[28]] schedule requests so that long ones do not delay short ones, and
Demikernel [[29]] gives applications one interface over DPDK, RDMA and
kernel sockets.

Demikernel is the most general of these, so it is worth saying why gslbd does not
build on it. The two agree on what matters: a request runs to its end on one core,
the reply is submitted in line, buffers have one owner at a time, and free buffers are
reused in the order that keeps them in the cache. But Demikernel is a Rust library that its authors
call a prototype, with no guarantees. In the paper each of its operating systems has a single thread. Its fast UDP path
needs DPDK, which takes the network card away from the kernel, and with it SSH, BGP,
health checks and DNS over TCP, unless there is a second card. It polls: with one database its polling
used almost 100% of a CPU where the original used 40%. And it is built for the
lowest latency inside one datacenter: its UDP path adds 125 ns to each
packet and reaches 70% of the peak throughput of Caladan, by its authors' measurement. The latency of
a DNS answer is dominated by the distance to the resolver, so for a DNS server the CPU time
per answer matters more. AF_XDP gives most of that saving (section 10.2) and leaves the
card with the kernel. What was taken over is an experiment: polling for a moment before
going to sleep, in section 10.4.

### 2.5 What was adopted, and what was not

Behaviour was reimplemented. No source was copied (appendix D).

| From | Adopted | Because |
|---|---|---|
| gdnsd | `up_threshold`: a region with less than that share of its weight up gives way | Or all of its traffic falls on the last survivors |
| | Ordered fallback regions | Clients in Europe go to America before Asia |
| | Batches of packets for each system call | Measured: 9% less CPU per query, 22% lower p99 |
| | Probes never touch the query path | A slow backend must not slow an answer |
| HAProxy, NGINX | Run-time state and weight for each backend (`/api/v1/pins`) | An operator acts faster than a configuration change |
| | `fast_interval` while a state is changing | A dead backend was down after 0.98 s and not 2.7 s |
| | `expect_body` | A health page can answer 200 and say "degraded" |
| Vinyl Cache | `rampup` and `warmup` | A recovered backend is not hit at once, and a standby site is never cold |
| | Several loaded configurations, and instant return to an old one | 0.3 ms |
| | A live query log that costs nothing while nobody reads | One atomic load per query |
| | `/healthz` asks through the DNS sockets | A stuck data path fails the check, although HTTP works |
| Google SRE | The lame duck state, `capacity=0` in a report | A backend about to stop says so, before a probe has to find out |
| | A capability score, `capacity=1..99` | A site at 30% gets 30% of its weight |
| | "Each will attract a roughly equal amount" | Checking gslbd against this sentence found a bug (section 4.3) |

| From | Rejected | Because |
|---|---|---|
| HAProxy, NGINX | Least connections, two random choices, stick tables, passive checks | They need to see the connections |
| | An agent on every backend | What it would say can be pushed as a report |
| | Backends given by name | A resolver inside the server brings failures of its own |
| Vinyl Cache | Healthy if $`k`$ of the last $`n`$ probes passed | More false alarms at the same speed (section 5.1) |
| | A language that runs for every query | More to attack, and no decision needs it. CUE runs once, when the configuration is loaded, and always ends |
| Google SRE | Subsetting | It needs clients numbered without gaps. Resolvers have no number |
| | Weights from CPU load | An answer acts for a TTL after it was given. A loop with that delay oscillates |
| katran | Maglev tables | Section 4.4 |
| Demikernel, DPDK | A user-space stack that owns the card | Section 2.4 |

# Part II. Design

## 3. Architecture

### 3.1 One rule

Everything that is slow, that can block or that can fail happens away from the
query. A query reads two things: a snapshot of the configuration that never changes,
and one health bit for each backend.

```mermaid
flowchart LR
  subgraph slow [Seconds]
    C[Configuration] -->|build, check, sign| S
    P[Probes] --> D[Detector]
    N[Peers] --> V[Vote]
    D --> V
    O[Operator] --> W[Overrides]
    R[Reports] --> H
    V --> H
    W --> H
  end
  subgraph fast [Nanoseconds]
    S[(Snapshot)]
    H[(Health bits)]
    Q[Query] --> A[Choose and answer]
    S --> A
    H --> A
    A --> Z[Reply]
  end
```

*Figure 3.1. What a query touches.*

- A reload builds a new snapshot and swaps one pointer. Queries under way finish on the old
  one. Targets that did not change keep their health.
- A change of health stores one bit. Nothing is rebuilt.
- Counters are kept by each thread for itself and added up when somebody reads them.

So a query takes no lock, allocates no memory, and cannot be held up by a backend, a
peer, an operator or a scraper.

### 3.2 Whose word counts

A backend is answered when these agree, from the strongest to the weakest:

1. **The operator.** `drain`, `up`, `down` or a weight, for one address, in every
   domain that has it.
2. **A report** that the backend, or a controller, sends about its capacity. 0 takes it out.
   A report is a lease: it ends by itself, so a reporter that dies cannot keep a backend out.
3. **The vote.** With `health.peers`, a backend goes down only when a strict majority of
   all configured nodes finds it down. A peer that does not answer abstains.
4. **The probe** of this node.

When nothing is left, a domain with `fail_open`, the default, answers all its backends
except the drained ones. Errors that belong to the host of the probe, such as no free file
descriptors, never count against a backend.

### 3.3 Several nodes

Nodes share nothing that a query needs. Each holds the whole configuration and its
own health. Two things can be exchanged, both over the admin interface and off the query
path: votes, and overrides (`health.share_overrides`). An override is a register in which the
last writer wins [[30]], spread by each node reading its peers once a second [[31]], with a clock
that never runs backwards even when the host's does [[32], [33]]. There is no primary. The same
set of overrides gives the same state on every node, in whatever order they arrived.

The clients reach the nodes by anycast, or by several name server records. gslbd puts its
service prefixes into a routing table of the kernel only while it answers its own test query, and
the BGP daemon of the host announces that table. The routes hang on a device that exists only
while the process holds it open, so they disappear with it, even after `SIGKILL`.

## 4. Choosing a backend

### 4.1 One model for all policies

There is no `policy:` setting. Four attributes of a backend and three of its domain cover what
other products have separate policies for.

| Want | Configure |
|---|---|
| Round robin | Equal `weight` |
| Weighted | Unequal `weight`. 0 drains a backend |
| Failover | `priority`. The lowest one with enough healthy weight serves |
| The nearest region | `region` on backends, `topology` with networks, `countries` or `continents`, and an ordered `fallback` |
| Not to overload a site that is nearly gone | `up_threshold`, 0.5 by default |
| The same backend for the same client | `affinity: client` |
| What to do when everything is down | `on_all_down: fail_open`, the default, or `servfail` |

A query goes through these steps:

1. The region of the client, then its fallback regions, then all backends.
2. In there, the lowest priority with enough weight up. "Enough" is first the
   `up_threshold`, then any healthy backend, then `on_all_down`.
3. Without affinity, `max_answers` backends at random by weight (section 4.3).
4. With affinity, the best `max_answers` backends for this client (section 4.4).

The client is the network in the EDNS Client Subnet option if there is one, and else the
resolver.

### 4.2 Cost

$`n`$ is the number of backends of a domain and $`k`$ the number of addresses in an answer.

| Choice | Where | Work | Measured |
|---|---|---|---|
| One, by weight | `state.pickTier` | $`O(n)`$ | About 4 ns for each backend |
| Several, by weight | `state.pickSpread` | $`O(n)`$, $`O(n \min(n,k))`$ at worst | About 9 ns |
| By client | `state.pickRank` | $`O(n)`$ | About 10 ns |

None allocates memory. A table that answers in $`O(1)`$ would have to be built again for each change of health. Up
to about 16 backends the choice costs at most a fifth of the cheapest packet path, so there is no such
table (section 10.1).

### 4.3 Several addresses by weight

Let $`w_i`$ be the weight of backend $`i`$ and $`W`$ the sum. A client may use an answer in two ways. If it takes the first address, the first
address must follow the weights. If the order is shuffled on the way, as BIND and Unbound do, a
backend gets $`1/k`$ of the traffic of each set it is in, so its presence must follow them too.

```math
P(\mathrm{first} = i) = \frac{w_i}{W}, \qquad P(i \in S) = \frac{k\,w_i}{W}, \qquad W = \sum_j w_j \tag{4.1}
```

Systematic sampling [[34]] gives both with one random number $`r`$ from $`[0, W)`$. Lay the
backends end to end, each as long as its weight, and take those at the points

```math
\left(r + \frac{jW}{k}\right) \bmod W, \qquad j = 0, \ldots, k-1 \tag{4.2}
```

A backend with $`k\,w_i \ge W`$ cannot get its share, because it can be in an answer only once. It is in every
answer, and the rule is applied to the rest. So with uneven weights that must hold exactly, use
`max_answers: 1`, the default.

Before this, the first address was drawn by weight and the others were its neighbours in the list. With
weights 100, 1, 1 and 1 and two answers, 3,000 queries gave the three equal backends 2,933, 62 and 67
answers. Drawing one after the other without putting back is simpler than (4.2) but wrong as well: with weights
3, 1, 1 and 1 the heavy backend gets 40% of the shuffled traffic and not 50%. It can also produce
$`\binom{n}{k}`$ different sets, each of which a signed zone has to sign, against at most $`n`$ here.

### 4.4 The same backend for the same client

Weighted rendezvous hashing [[35], [36]] gives every pair of client $`c`$ and backend a score, and takes the best:

```math
i^{\star} = \arg\max_i \frac{w_i}{-\ln h(c,i)}, \qquad P(i^{\star} = i) = \frac{w_i}{W} \tag{4.3}
```

where $`h`$ is a hash with values in $`(0,1)`$. Its properties are tested one by one
(`TestMovement*`):

- When a backend fails, only its own clients move, and they spread over the others by weight.
- A new backend takes clients only for itself.
- A higher weight only gains clients and a lower one only loses them.
- The order of the list does not matter.
- With several answers, a failure costs a client only the failed address.

Maglev [[3]] answers in $`O(1)`$ for very large sets, but builds its table anew for each change and moves some
clients that did not have to move. Jump hash [[37]] cannot take out an arbitrary backend. Alias tables [[38]] forget
who had which backend. AnchorHash [[39]] would be a candidate for pools far larger than those of a DNS name.

**In integers.** Two nodes must agree on (4.3) to the last bit, or a client gets a different backend from each.
Floating point does not promise that: a compiler may fuse a multiplication and an addition into one rounding [[40]], which
it does on arm64, ppc64le, s390x and riscv64, and not on amd64. So $`l = -\ln h`$ comes from a
table of 4,096 intervals with interpolation, exact to $`8\times 10^{-9}`$, and two scores are compared in 128 bits as

```math
w \cdot l' > w' \cdot l \tag{4.4}
```

Six processor architectures, one of them big endian and one with 32 bits, give the same answers to the same
vectors (`make determinism`). It is also up to 30% faster than the floating point it replaced.

**The limit.** The split follows the weights only when there are many client networks of similar size. With networks that send
$`t_1, t_2, \ldots`$ queries, the share $`p`$ of a backend is off by about

```math
\sqrt{\frac{p(1-p)}{N}}, \qquad N = \frac{\left(\sum t\right)^{2}}{\sum t^{2}} \tag{4.5}
```

One public resolver that sends 80% of the queries gave two equal backends 92% and 8%. The status API shows the share of
answers next to the share of weight, so that this can be seen.

### 4.5 Coming back slowly

After a backend recovers, its share $`\sigma`$ grows in a straight line for `rampup`, and the settled backends divide the rest.

```math
\sigma = r\,\frac{w}{W}, \qquad r = \min\left(1, \frac{t - t_{\mathrm{up}}}{\mathrm{rampup}}\right) \tag{4.6}
```

To scale the weight and not the share would be wrong. A backend of weight 9 next to one of weight 1 would have
47% of the answers after a tenth of the time, and not 9%: $`0.9/(0.9+1) = 0.47`$.

### 4.6 Records that follow health

A record that leads to a domain, such as SRV, NAPTR, HTTPS or SVCB, is left out while that domain has no
healthy backend. When that holds for all records of a set, all are answered.

## 5. Detecting failure

### 5.1 Failures in a row

A backend goes down after `fall` failed probes in a row and comes back after `rise` good ones. If each probe fails
by itself with probability $`p`$, the mean number of probes until a healthy backend is marked down is

```math
\frac{p^{-\mathrm{fall}} - 1}{1-p} \tag{5.1}
```

and a dead one is found within

```math
1.1 \cdot \mathrm{fall} \cdot \mathrm{interval} + \mathrm{timeout} \tag{5.2}
```

where 1.1 is the largest jitter. The other common rule, "healthy if $`k`$ of the last $`n`$ probes passed", needs
$`d = n-k+1`$ failures as well, but accepts them in any place of the window. Its chance of a false alarm is
therefore about $`\binom{n}{d}p^{d}`$ and not $`p^{d}`$, at the same speed.

### 5.2 Loss comes in bursts

Real probes do not fail by themselves. A pause for garbage collection, a changing route or a full
queue lasts longer than one interval [[15]]. The model for that is the Gilbert channel [[13], [14]]: a good and a bad
state with fixed odds of changing. With loss $`p`$ and bursts of $`B`$ probes on average, (5.1) becomes [[6]]

```math
\frac{1 + A\alpha}{A\,(1-b)^{\mathrm{fall}-1}}, \qquad b = \frac{1}{B}, \quad A = \frac{b\,p}{1-p}, \quad \alpha = \sum_{i=0}^{\mathrm{fall}-2} (1-b)^{i} \tag{5.3}
```

With an interval of 2 s, `fall` 3, `rise` 2 and 1% loss, (5.1) promises one false alarm in 561 hours. In bursts of three
probes it is one in 22 minutes. The promise was wrong by a factor of 1,500. A burst of three lost probes is an outage of
six seconds to a client, so to mark the backend down is defensible. To say that it will not happen is not.
`gslbd -check` prints both numbers for every check in a configuration.

### 5.3 A backend that is only partly broken

A backend that loses a quarter of its requests is a gray failure [[16]]. Three failures in a row are rare then,
so a counter keeps it in the answers 96% of the time. The question has to be a statistical one: does this backend lose
probes at the rate $`q_1`$ of a broken one (`failed_loss`, 25%), or at the rate $`q_0`$ of a healthy one
(`healthy_loss`, 1%)? Page's CUSUM [[10]] adds the evidence of each probe to a sum that never falls below 0, and calls
the backend down when the sum reaches $`h`$:

```math
\text{failed: } +\ln\frac{q_1}{q_0}, \qquad \text{passed: } -\ln\frac{1-q_0}{1-q_1}, \qquad h = \ln(\text{wanted probes between false alarms}) \tag{5.4}
```

Lorden proved that false alarms then lie at least $`e^{h}`$ probes apart on average [[11]], and Moustakides that no other test
finds the change sooner at that rate [[12]]. Wald's sequential test [[41]] is its ancestor.

```yaml
checks:
  web:
    type: http
    detector: cusum          # default: consecutive
    healthy_loss: 0.01       # probes lost by a healthy backend
    failed_loss: 0.25        # loss at which it must go out
    false_down_every: 24h    # wanted time between wrong downs
```

`fall` has no meaning for it. `rise` does, and is 9 by default, because a backend that loses a quarter of its probes
still passes nine in a row with probability $`0.75^{9} = 7.5\%`$. The sums are integers, so that the Markov chain behind them
has finitely many states and can be solved exactly (`internal/qos`). Rounding always goes to the side that keeps Lorden's bound true. That
makes false alarms about 15 times rarer than asked for with the defaults, and detection a little slower.

| 25% loss, independent | In a row: fall 3, rise 2 | CUSUM: rise 9 |
|---|---|---|
| Share of time it is answered, from the chain | 96.4% | 27.6% |
| The same, 20 simulated hours | 96.7% | 27.6% |
| The same, with real packet loss | 94% | 29% |
| A dead backend goes out after | 3 probes | 4 probes |
| 50% loss is found after | 35 s | 20 s |

*Table 5.1. The two detectors on a backend that is partly broken. Interval 2 s, timeout 1 s.*

### 5.4 The view of one node

A node that is cut off sees every backend fail. If $`m`$ nodes are wrong independently with probability $`q`$, a strict
majority is wrong with probability

```math
P_{\mathrm{wrong}} = \sum_{j > m/2} \binom{m}{j} q^{j} (1-q)^{m-j} \tag{5.5}
```

For $`q = 0.01`$ that is $`3 \times 10^{-4}`$ with three nodes and $`10^{-5}`$ with five. Nodes in one place do not fail
independently, so put them in different places.

### 5.5 How many probes at once

By Little's law the number of probes under way is at most $`L`$. If that is above `max_in_flight`, $`M`$, every round takes longer.

```math
L = \sum_{\mathrm{targets}} \frac{\mathrm{timeout}}{\mathrm{interval}}, \qquad \text{round} \approx \text{targets} \cdot \frac{\mathrm{timeout}}{M} \tag{5.6}
```

gslbd computes this at start and warns when the limit is too low. A target that several domains share is probed once.

## 6. The path of a packet

### 6.1 Where the time goes

Take packets in batches of $`B`$. The CPU time for one query is then

```math
C(B) = a + \frac{b}{B} \tag{6.1}
```

with $`a`$ the work for each packet and $`b`$ the work for each pair of system calls. On loopback $`a`$ was about 800 ns and
$`b`$ about 400 ns, close to what the netmap paper found for a system call that moves packets [[17]]. At $`B = 64`$ the second term is
gone, and with it everything that batching can give.

What is left is $`a`$, and it belongs to the kernel: 85% of the CPU time was in its send and receive calls and 5.7% in the DNS logic.
That has two consequences.

- **A faster language does not help.** By Amdahl's law a handler that took no time at all would save 5.7%.
- **There are two things to work on:** to waste none of the kernel's work, and to leave the kernel's work out. Sections 6.2 to 6.4 do the
  first, and 6.5 the second.

### 6.2 One packet, one CPU

Each CPU has a socket of its own and a thread of its own, called a reader. A small BPF program picks the socket of the CPU that took the packet from
the network card. So a packet stays on one CPU from the interrupt to the reply: its data is in that cache, and no
other CPU has to be woken [[18]].

The readers wait in `ppoll` themselves, outside of the Go runtime. A batch keeps the kernel busy for tens of microseconds.
Go would take such a call for a blocked one and hand the work of the thread to another, over and over.

Pinning is off when gslbd may use fewer CPUs than the host has, for example in a container with a CPU limit. The scheduler of
the kernel then knows better which CPU is free. The log line `dns listening` says which it is (`cpu_steering`).

### 6.3 An idle CPU helps

The first rule alone would waste CPUs when a network card has fewer queues than the host has CPUs, or spreads the packets badly.
So a reader with nothing to do takes a batch from one that is behind, which is work stealing as in ZygOS [[19]].

When does a reader that is behind wake another? A wake-up costs about as much as a small batch. One full batch is a burst. Two in a row
mean that a batch of queries waited for as long as a batch takes. To wait exactly as long as the wake-up costs is never more than
twice as bad as knowing the future, whatever comes [[42]]. There is no setting to tune.

### 6.4 Work that takes long waits by itself

With DNSSEC, an answer that was given before has its signature in a cache. A new one costs over 100 times as much as a cached one, and with
`affinity: client` and several addresses it is the client who decides how many new ones are needed. Requests with such different costs
in one line make the cheap ones wait for the expensive ones [[27], [28]].

So a query that needs a new signature goes to a line of its own, and a reader makes one signature between two batches. That line is
bounded. When it is full, these queries are dropped, and only these. Next to as many of them as the server can make, the median of
all other answers went from 19 ms to 0.1 ms.

### 6.5 Around the network stack

With `xdp.bypass`, the XDP program (section 7.2) does not pass a query to the kernel. It redirects it into memory that the reader of the receive queue
shares with the kernel, through an AF_XDP socket. The reader parses the frame, writes the answer directly behind the headers of a free frame, swaps the addresses,
and hands it back to the driver.

```mermaid
flowchart TB
  NIC[Queue i of the network card] --> X{XDP program: budget, cookie}
  X -->|over budget| DROP[Dropped]
  X -->|plain query for our address| R[Ring of reader i]
  X -->|TCP, fragments, VLAN, options, all else| K[Network stack of the kernel]
  K --> S[Socket of reader i]
  R --> A[Reader i on CPU i: the same answer code]
  S --> A
  A -->|reply from the ring| NIC
  A -->|reply from the socket| K
```

*Figure 6.1. The two ways to a reader.*

Four decisions matter.

- **The reader sleeps when there is nothing to do.** It waits for its ring, its socket and a wake-up from others in one `ppoll`. An idle server uses no CPU,
  which a server that polls cannot say.
- **The code that answers is the same.** Only the headers are new, about 100 lines. What the program does not recognise as a plain
  query goes through the kernel as before, so nothing is answered differently and nothing is lost.
- **It needs the filter.** Queries that go around the kernel also go around its firewall. The budget of the XDP program is then the only
  one between the network card and the server.
- **The driver decides how good it is.** With zero-copy the card writes into the shared memory. Without it the kernel copies each packet, which
  for a small packet is cheap, and still leaves out the stack.

It is off by default. What it costs in operation is in [docs/xdp.md](docs/xdp.md#10-the-bypass): the host's firewall, its connection
tracking and `tcpdump` do not see the queries that take this way.

### 6.6 How long a query may wait

Near saturation the time in the queue is all that counts. For one server, Kingman's approximation says

```math
E[W] \approx \frac{\rho}{1-\rho} \cdot \frac{c_a^{2} + c_s^{2}}{2} \cdot E[S] \tag{6.2}
```

with $`\rho`$ the load, $`E[S]`$ the time for one query and $`c_a`$, $`c_s`$ the variation of arrivals and of service. At 90% load a query waits for about nine others, at 99%
for about ninety-nine. So capacity is planned at half load (chapter 12).

Two limits hold when that plan fails. The socket buffer has room for about 5 ms of a million packets per second, at 768 bytes of kernel memory
for each. The ring of the bypass holds 2,048 queries. And a query that waited in a socket for longer than `dns.shed_after` is dropped, because the resolver has asked
somebody else by then. That judges the time a packet has spent and not the length of the queue, which is the idea of CoDel.

### 6.7 Why Go

| Argument for another language | Measured |
|---|---|
| The handler would be faster | It is 5.7% of the work |
| No garbage collector | One collection in 18 million queries. The query path allocates nothing |
| Only the hot part in C, Zig or Rust | A call across the border costs 16 ns, a quarter of the handler, and the snapshot would have to exist twice |
| Kernel bypass needs C or Rust | An earlier version of this text said so. The bypass above is Go, apart from the XDP program, and faster than that of Knot DNS on 1 to 4 cores (section 10.2) |

What a second language would certainly bring is a second toolchain, a second memory model and a second list of vulnerabilities to follow.

`unsafe` is confined to two files, [udp_linux.go](internal/dnsserver/udp_linux.go) and [xsk_linux.go](internal/dnsserver/xsk_linux.go), and the linter keeps it there.

### 6.8 What makes the handler cheap

| Choice | Effect |
|---|---|
| Parse and write the wire format in buffers that the thread owns | No objects and no garbage. The question is copied byte for byte, so the case of its letters comes back as it was |
| A snapshot behind one pointer | No lock. A reload swaps the pointer |
| Health as one atomic bit | No map and no lookup for each backend |
| A random generator for each thread | OpenGSLB takes one lock for each weighted answer |
| Counters for each thread, 128 bytes apart | No cache line travels between CPUs |
| Histograms with a base of $`2^{2^{-s}}`$ | The bucket comes from the bits of the number, with no logarithm, in 3 ns |

## 7. Defence

Who may attack what, and what is left over, is in the [threat model](docs/threat-model.md). This chapter explains the mechanisms.

### 7.1 Limiting answers

A reflector is stopped by limiting what one victim can receive. Each pair of client network (/24 or /56) and name has a budget, kept by GCRA [[43]]. It stores one number for each key, the
theoretical arrival time $`\mathrm{TAT}`$. With an interval $`T`$ between answers and a burst $`\tau`$, an answer at time $`t`$ is within budget when

```math
t \ge \mathrm{TAT} - \tau, \qquad \text{and then} \qquad \mathrm{TAT} \leftarrow \max(\mathrm{TAT}, t) + T \tag{7.1}
```

A decision takes 12 ns, and 48 ns when all cores fight over one key. All threads share one table. A table for each thread, with a share of the budget, dropped legitimate
queries at 65% of the limit, because they do not arrive evenly.

Some of the answers over budget are sent truncated, so that a real client comes back over TCP. A client with a valid DNS cookie [[44]] has proven its address and is exempt.
`dns.max_udp_size_without_cookie` limits every single answer to a client that has not.

### 7.2 Dropping a flood in the driver

The XDP program gives each source network a budget with the same algorithm, exact over all CPUs, and checks DNS cookies in the kernel, so that a flood from
forged addresses can be held to a budget of its own while clients with a cookie pass. It runs before the kernel has spent anything on the packet. Past the
rate at which the queues can run the program, packets are lost before it, good ones too. How to size it is in [docs/xdp.md](docs/xdp.md).

### 7.3 What one forged query reflects

| Query of 40 to 45 bytes | Unsigned | Signed, ECDSA P-256 | Signed, RSA 2048 |
|---|---|---|---|
| A, one address | 60 B, 1.4x | 274 B, 6.2x | 658 B, 15x |
| AAAA, 16 addresses | 492 B, 11x | 706 B, 16x | 1,090 B, 25x |
| A name that does not exist | 118 B, 2.6x | 840 B, 19x | truncated, 1.0x |
| DNSKEY | | 414 B, 10x | 1,190 B, 30x |

*Table 7.1. Size of one answer and its ratio to the query. `max_udp_size` is 1,232 and the zone has two keys, as during a rollover.*

Addresses are small and signatures are not. With `dns.max_udp_size_without_cookie: 128`, whatever is larger is sent truncated, about as long as the query. That is off
by default, because every signed answer would then cost a resolver without cookies a TCP connection.

### 7.4 The admin interface

It listens on loopback. A change needs a token, a client on loopback, and a request that names the server by address or `localhost`, so that a web page in the operator's
browser cannot make it. The operator page is HTML from the server, with no script at all, and its content security policy forbids any.

<a id="telemetry"></a>

## 8. Telemetry

The query path touches no lock and no map to count something. Each thread counts for itself, and the counters are added up when they are read.

**The number of series is fixed.** No metric carries a domain, a backend, a client or a name. gslbd exports the same 69 with 10 domains or 100,000. Details for
each backend are in `/api/v1/status` and in the logs, where they cost nothing until somebody asks.

The same metrics come as OTLP over HTTP, as Prometheus text and as OpenMetrics. The OTLP exporter is about 200 lines of its own, because the instruments of the
OpenTelemetry SDK take a lock and look up a map for each value. Its output is tested against the official message definitions. Logs are
one JSON object for each line in the OpenTelemetry data model. The table of metrics is in [appendix B](#appendix-b-metrics).

**The query log** records nothing while nobody reads it. `GET /api/v1/log?q=<query>` streams what a filter selects:

```text
rcode == SERVFAIL and client in 192.0.2.0/24
qname ~ "^api\." and transport eq tcp
```

A slow reader loses lines, counted in `gslb.querylog.dropped`. A query never waits. While somebody reads, a record costs 45 ns. The same records can go to a dnstap collector
(`dnstap: {address: /run/dnstap.sock}`), as query and response, with the bytes as they were on the wire. A collector that is slow or away loses messages, also counted, and gslbd
connects again by itself.

# Part III. Evidence

## 9. Method

### 9.1 What is compared

gslbd is compared with gdnsd 3.8, Knot DNS 3.3 and NSD 4.8 as Ubuntu 24.04 ships them, and with its own release v0.3.0. All get the same zone, one thread for each CPU, no rate limit, and
large socket buffers. Knot DNS also runs in its XDP mode. gdnsd cannot sign, and Knot DNS and NSD do not choose by weight, so they are left out of those questions.

These are different programs with different purposes. Knot DNS and NSD serve large zones, transfer them, and hold far more names than gslbd ever will. What is compared
is one thing only: what an answer costs.

### 9.2 Where

| Name | What it is |
|---|---|
| NIC | AWS, one placement group. The server is a `c6in.4xlarge`: Xeon 8375C, 8 cores with 16 threads, network card `ena` with 16 queues, Linux 7.0. Four clients with 8 threads each |
| Internet | AWS hosts in several regions |
| Loopback | An Apple M4, Linux in a virtual machine, client and server on the same host |

Loopback has no driver, no interrupts and no DMA. It compares versions of one program. It says nothing about capacity.

A virtual machine is enough for the network card. The machine without a hypervisor (`c6in.metal`) has the same kind of card and costs seven times as much.

### 9.3 How

- The clients run dnsperf. It keeps a fixed number of queries open and waits for each answer, so this is a load test and not a flood. For latency it sends at a fixed rate.
- One server runs at a time. The order of servers and core counts is random and new in each round, so that what drifts on a cloud host hits all of them.
- For $`N`$ cores, all other CPUs of the host are switched off. The network card gets one queue for each thread, and each queue interrupts its own CPU.
- CPU time is that of the whole host, the kernel's work included. The CPU time of the process alone would leave out what the kernel does in interrupts.
- A ratio is given with its 95% interval (Student's $`t`$, on logarithms). A single run is called a single run.
- The scripts are in [scripts/compare/](scripts/compare/), and [docs/measurements.md](docs/measurements.md) has every table and the commands.

### 9.4 When a number is allowed in here

Each comes from a run of the version that it is about. When a later run did not confirm a number, the number went. Two such cases: an earlier text said that v0.4.0 is 13% to 61% faster than
v0.3.0 on loopback, which came from a build before the last changes, and that it is 4% to 49% faster than gdnsd, which had measured the size of gdnsd's socket buffer.

## 10. Results

### 10.1 The program alone

OpenGSLB solves the same problem and is also written in Go. Both were given four weighted backends with live health and a query with EDNS, on an Apple M4.

| | One core | Eight cores | Allocations per query |
|---|---|---|---|
| OpenGSLB, without parsing and packing | 1,472 ns | 882 ns | 64 |
| gslbd, with them | 90 ns | 18 ns | 0 |
| gslbd, signed answer / signed denial | 183 / 171 ns | | 0 |

*Table 10.1. The answer code without a network.*

The choice of a backend is linear in the number of backends:

| Backends | 2 | 4 | 16 | 64 | 100 |
|---|---|---|---|---|---|
| By weight, one answer | 27 ns | 37 ns | 93 ns | 287 ns | 428 ns |
| By weight, four answers | | 74 ns | 161 ns | 527 ns | 923 ns |
| Sticky (weighted rendezvous) | 35 ns | 53 ns | 175 ns | 648 ns | 994 ns |

*Table 10.2. Time to choose, on an Apple M4.*

A whole answer costs 4,900 ns of CPU time on a network card (section 10.2). Next to that, a table that makes this $`O(1)`$ would gain nothing for a usual pool, and about 1.2x for a sticky domain with 100
backends. The bypass makes everything else cheaper, so there it would gain up to 1.8x. It is the next thing to build for such domains (section 13.3).

### 10.2 One to eight cores

| Thousands of answers per second | 1 core | 2 cores | 4 cores | 8 cores |
|---|---|---|---|---|
| **gslbd with the bypass** | **854** | **1,559** | **2,771** | **3,847** |
| the same, interrupts on the second threads (section 10.4) | | | 2,659 | **4,670** |
| Knot DNS with XDP | 697 | 1,323 | 2,302 | 3,816 |
| **gslbd v0.4.0** | **408** | **773** | **1,481** | **2,893** |
| gdnsd | 417 | 770 | 1,422 | 2,624 |
| NSD | 377 | 682 | 1,248 | 2,222 |
| gslbd v0.3.0 | 371 | 672 | 1,268 | 1,820 |
| Knot DNS | 337 | 617 | 1,125 | 2,050 |

*Table 10.3. A records over a network card. Means of three runs, 4,000 queries open. The standard deviation is below 4%, except 8.3% for the bypass on 4 cores and 5.5% for Knot DNS with XDP on 8.*

- **Of the servers that use the kernel's network stack, gslbd is the fastest on 8 cores,** 10% ahead of gdnsd. On 1 to 4 cores the two are within 4% of each other: gdnsd is ahead on one core and gslbd on four. NSD and Knot DNS are
  behind both.
- **v0.4.0 scales where v0.3.0 did not.** On 8 cores it does 1.59 times as much, because a packet stays on its CPU.
- **The bypass doubles that:** 2.09 times on one core, 1.87 times on four. An answer costs 2,350 ns of CPU time and not 4,930.
- **It is faster than Knot DNS with XDP** by 23%, 18% and 20% on 1, 2 and 4 cores. On 8 they are level, because the network card gives XDP only 8 queues for 16 threads and half of the CPU
  is idle in both. With the interrupts moved to the idle threads, gslbd does 4.67 million and still leaves half of the CPU idle.

The clients cannot send much more than that, so the last number is a lower bound.

| One core | A record | Missing name | One of 3 by weight | Signed A | Signed denial |
|---|---|---|---|---|---|
| gslbd with the bypass | 845 | 843 | 830 | 677 | 443 |
| Knot DNS with XDP | 704 | 601 | | 567 | 384 |
| gdnsd | 427 | 402 | 404 | | |
| gslbd v0.4.0 | 409 | 408 | 406 | 367 | 295 |
| NSD | 379 | 358 | | 358 | **326** |
| Knot DNS | 338 | 313 | | 299 | 237 |

*Table 10.4. Thousands of answers per second for each kind of question. Means of three runs in a separate campaign.*

**Where others are better:** NSD gives signed denials 11% faster than gslbd without the bypass. gdnsd is 2% to 4% faster on a plain A record on one core.

### 10.3 How long an answer takes

| Four cores | Server | Median | 90% | 99% | CPU time per answer |
|---|---|---|---|---|---|
| 100,000/s | gslbd with the bypass | 69 µs | 99 µs | 139 µs | 11.5 µs |
| | Knot DNS with XDP | 73 µs | 101 µs | 147 µs | 12.0 µs |
| | gslbd v0.4.0 | 73 µs | 103 µs | 127 µs | 14.6 µs |
| | gdnsd | 75 µs | 105 µs | 135 µs | 14.9 µs |
| 500,000/s | gslbd with the bypass | 109 µs | 151 µs | 367 µs | 5.2 µs |
| | Knot DNS with XDP | 111 µs | 155 µs | 495 µs | 5.3 µs |
| | gslbd v0.4.0 | 115 µs | 155 µs | 351 µs | 7.7 µs |
| | gdnsd | 119 µs | 159 µs | 527 µs | 8.8 µs |
| 1,000,000/s | gslbd with the bypass | 117 µs | 251 µs | 2.6 ms | 3.9 µs |
| | Knot DNS with XDP | 123 µs | 251 µs | 2.7 ms | 4.3 µs |
| | gslbd v0.4.0 | 135 µs | 327 µs | 2.7 ms | 6.4 µs |
| | gdnsd | 135 µs | 607 µs | 3.1 ms | 6.6 µs |

*Table 10.5. Round trip from the client at a fixed rate. Medians of three runs of 3 s.*

**The bypass is a gain in throughput, not in latency.** It takes 4 to 18 µs off the median, and at 99% it is no better than the sockets. Most of a round trip is the network between two hosts and the wake-up of a thread, which are the same for all four.
The 2.6 ms at the end belong to the clients, which send in bursts at that rate, and all servers show them.

What a user sees is the time to the resolver and back, some milliseconds. For that, more places with anycast help, and no server does.

### 10.4 Four experiments

| Idea | From | Result | Kept |
|---|---|---|---|
| Go around the stack with AF_XDP | [[22], [24], [25]] | 1.9 to 2.1 times the answers | Yes, off by default |
| Keep interrupts away from the threads that answer | [[20]] | 21% more on 8 cores, where threads were idle. Nothing on 4, where none was | As advice (section 14.10) |
| Let the kernel poll the queues for the reader | [[20]] | 4% to 6% fewer answers | No |
| Poll for 50 µs before going to sleep | [[29]] | The median falls by 2 µs. At 100,000/s the CPU time triples | No |

*Table 10.6. What the papers promise and what it did here.*

Two of four did not carry over, and both for the same reason. The papers measure servers whose cores do nothing else and where a microsecond matters. A DNS server is idle most of the time and shares its
CPUs with health checks, BGP and the kernel.

**Zero-copy.** The `ena` driver of the Linux kernel copies each packet once for AF_XDP. The one that Amazon publishes separately can let the card write into the shared memory. The same hosts with that driver:

| Thousands of answers per second | 1 core | 4 cores | 8 cores |
|---|---|---|---|
| gslbd with the bypass | **1,632** | **4,846** | **4,802** |
| Knot DNS with XDP | 841 | 2,900 | 4,646 |
| gslbd v0.4.0, kernel sockets | 408 | 1,466 | 2,872 |
| gdnsd | 426 | 1,392 | 2,622 |

*Table 10.7. With Amazon's driver 3.0.0 and zero-copy. Means of three runs. The standard deviation is below 3%, except 3.4% and 5.9% for gdnsd.*

One core answers 1.63 million queries per second, four times what it does through the kernel, for 1,230 ns each. From 4 cores on the clients are the limit: on 8 cores 11 of 16
threads were idle. At 500,000/s the median falls from 109 to 97 µs. The price is a driver that is not part of Linux, and an upgrade that interrupts the card (section 10.8).

### 10.5 From v0.3.0 to v0.4.0 on loopback

Seven pairs of runs in random order, both built from their tags: 12% to 44% more answers, the most where packets arrive on fewer CPUs than answer. On the network card it is 10% to 59%. Loopback was a fair
guide here, but only for two versions of one program ([docs/measurements.md](docs/measurements.md), section 5).

### 10.6 A flood

One network sends as fast as it can for 3 s, while another asks normally.

| | Flood | CPU time of gslbd | The other network |
|---|---|---|---|
| Without the filter | 8.9 to 9.2 million | 9.6 to 12.5 s | 5 to 8 of about 30 failed |
| With it | 12.4 to 12.6 million | 0.02 to 0.03 s | None of 40 failed |

*Table 10.8. Four runs each on loopback, generic mode.*

One drop costs 50 ns on the Xeon. The rate at which a real network card drops a flood is not measured (section 13.1).

### 10.7 Failover over the internet

Three nodes in Oregon, Frankfurt and Singapore watched 250 backends in Virginia, which were killed and repaired 8 times each. The times were predicted before the run, with no parameter fitted to it.

| Fault | Event | Mean | Predicted | 99% | Predicted | Longest |
|---|---|---|---|---|---|---|
| Packets dropped | down | 7.94 s | 7.94 s | 9.25 s | 9.23 s | 9.40 s |
| | up again | 3.91 s | 3.94 s | 5.73 s | 5.73 s | 6.08 s |
| Port closed | down | 5.31 s | 5.31 s | 6.75 s | 6.79 s | 7.25 s |
| | up again | 3.50 s | 3.50 s | 5.02 s | 4.99 s | 5.30 s |

*Table 10.9. 12,000 changes with `interval: 2s, timeout: 1s, rise: 2, fall: 3`. None was missed, and no test rejects the prediction (p from 0.19 to 0.95).*

False alarms at 1% loss, in bursts: 1,249, where the model predicts 1,306.

### 10.8 Upgrades

An upgrade without XDP lost none of 2.8 million queries. With XDP on this network card, v0.4.0 lost all traffic for 53 ms, which nobody had noticed before this work because the tests ran on virtual
interfaces. Now the old process passes the program on and it is never taken off. After that, 15 upgrades with the filter and 5 with the bypass lost nothing. Five more, right after the driver had been loaded, saw one
gap of 73 ms with a cause that is not known. With zero-copy an upgrade still interrupts the card, because Amazon's driver starts all queues again for each socket: about 4% of the queries failed with
five upgrades in 14 s.

<a id="testing"></a>

## 11. Verification

### 11.1 The rule

A feature is finished when a test drives the real binary and proves it: a process with a configuration file, real sockets, real health endpoints and real signals. Unit
tests miss what only shows when these meet. [docs/testing.md](docs/testing.md) lists every claim with its test. `make check` runs all of it, and so does GitHub Actions for each change.

| Suite | What it is | Finds |
|---|---|---|
| Unit | With the race detector. Answers are checked against `miekg/dns`, formulas against exact solutions, published vectors against the RFC | Wrong bytes and wrong arithmetic |
| Fuzzing | The parser, 16 million inputs so far, no crash | What nobody thought of |
| End to end | The real binary, built with the race detector, on Linux | What only shows between processes |
| Simulation | The real checker, answer path, limiter and signer in a virtual machine where time and chance come from one seed. 256 seeds, 1.6 million answers checked. A failure is replayed from its seed | Rare orders of events |
| Chaos | Faults from outside: lost packets, partitions, floods, no memory, no file descriptors, `SIGKILL`, `SIGSTOP` | What the worst day does |
| Packets | 386 packets made with scapy, through the XDP program, against verdicts written by hand. Real tunnels | Wrong verdicts in the kernel |
| Kubernetes | A real API server with the restricted security standard | Wrong manifests |

### 11.2 Under faults

A critical error is a crash, a hang, a data race, an address that is not configured, a query that is not answered although it must be, growth without limit, or a server that does not recover.

| Fault | Result |
|---|---|
| Every backend changes state every 20 to 80 ms, under load | 625,000 queries, none failed |
| 40 reloads, some of them broken, and an upgrade, while backends change state | 326,000 queries, none failed |
| Backends that hang, trickle, reset, redirect or send 64 MiB | Found in 1.01 s. Little's law allows 2.15 s |
| Garbage at 80,000 packets/s, then a flood from every core | None lost during the garbage. Back to normal 4 to 16 ms after the flood |
| One CPU, 64 MiB, 5,000 domains, a busy host | 19,000 queries, none failed |
| 10% loss, 30 ms delay, reordering and duplicates on every packet | No wrong answer. A resolver that tries four times gets one |
| A partition of 3 s | Answers 1 ms after it ends, backends back after 0.6 s |
| The process is frozen for 2.5 s | No backend marked down. First new answer 14 ms after it ends |

### 11.3 What the tests found

The value of a test is what it finds. Some of what these did:

- **Replies to others were lost** when a batch had a query from source port 0. This was in every release up to v0.3.0 ([advisory](https://github.com/BulzN/gslbd/security/advisories/GHSA-h5rh-3j6f-ffgv)).
- **One client could stop a signed zone,** also up to v0.3.0 ([advisory](https://github.com/BulzN/gslbd/security/advisories/GHSA-7535-jw5v-6284)).
- An upgrade lost 6 queries of 173,000, because the old process closed sockets whose packets it had read. Now it answers them first.
- Replies on a wildcard address left from the wrong address.
- A rate limit split over the threads dropped legitimate queries at 65% of the limit.
- With several addresses in an answer, some backends got far less than their weight (section 4.3).
- `gslbd -check` promised 1,500 times fewer false alarms than loss in bursts causes (section 5.2).
- An upgrade with the XDP filter lost all traffic for 53 ms on a real network card, up to v0.4.0. The tests with virtual interfaces had lost one query now and then, and that was the clue.
- Linux itself refuses about one datagram in a million for a socket that is open, when other programs on the host connect sockets all the time. An echo server of 60 lines shows it too.
- A second reading of the bypass, after every test had passed, found four setups in which it lost queries without a word: a VLAN on top of the interface, a bond, fewer send queues than receive queues, and generic mode with
  some drivers. gslbd now works in them or refuses to start. All four look healthy from the host itself.
- Two tests were dishonest and were rewritten. One pretended that overload loses nothing.

## 12. Capacity

### 12.1 A billion queries per second

The question comes up for every load balancer, so here is the arithmetic. One server cannot do it. A fleet can, because nodes share nothing that a query needs: twice as many nodes answer twice as
many queries.

Let $`c`$ be the answers per second of one core on a network card, and let every node run at half load, so that the loss of a site and a burst both fit. Then

```math
\text{cores} = \frac{10^{9}}{0.5 \cdot c} \tag{12.1}
```

| Path | $`c`$, measured on 4 cores | Cores | Servers with 64 cores |
|---|---|---|---|
| gslbd v0.3.0 | 317,000 | 6,300 | 99 |
| gslbd v0.4.0 | 370,000 | 5,400 | 85 |
| With the bypass | 693,000 | 2,900 | 46 |
| With zero-copy | 1,210,000 or more | 1,650 | 26 |

*Table 12.1. What a billion answers per second would take. The last column assumes that 64 cores scale like 4, which nobody has measured.*

It would also take 2 billion packets per second, 1.1 Tbit/s in and 1.3 Tbit/s out, and with 26 servers 50 Gbit/s on each. At that point the network and not the server is what one buys.

### 12.2 What is wrong with the question

1. **No authoritative server gets a billion legitimate queries per second.** Resolvers cache. What arrives is about

   ```math
   \lambda = \frac{\text{resolver networks} \times \text{names in use}}{\mathrm{TTL}} \tag{12.2}
   ```

   With a TTL of 30 s, a billion per second would need 30 billion pairs of a network and a name. Traffic of that size is an attack. The real task is to answer the legitimate
   queries during one, and for that dropping cheaply (section 7.2) matters more than answering cheaply.
2. **"No errors" has to be defined at the server.** Here it means: up to a stated share of the measured capacity, no query is dropped by gslbd or by the socket buffers, and no answer is
   wrong. `TestLoadZeroErrors` checks that. The internet loses packets whatever the server does, and resolvers ask again.
3. **Nothing above 8 cores is measured.** The per-core rate falls between 1 and 8 cores (408,000 to 362,000 for v0.4.0), and a bigger machine has more than one socket.

### 12.3 What a node needs

A usual node needs far less than this. Measure or estimate the peak, double it for a burst and again for the loss of a site, and compare with table 10.3. One core with ordinary sockets carries 100,000 queries per second at a quarter of its
capacity. Two nodes on two networks (RFC 2182) matter more than the size of either.

## 13. Discussion

### 13.1 Threats to validity

- **One kind of network card.** All numbers with a card come from `ena`, the virtual card of AWS. Others have other drivers, more queues and other limits with XDP.
- **One processor.** A Xeon of 2021. How the numbers relate should hold elsewhere. How large they are will not.
- **Few clients.** Four hosts with 256 sockets. Real traffic has thousands of sources, and spreads more evenly over the queues.
- **Small zone.** 1,000 names, all in the cache of the CPU. A GSLB has few names, so this is close to its use. For a server of a large zone it would not be.
- **The author measured the author's program.** The scripts are public, the other servers are configured as their documentation says, and the cases that they win are in the tables. Nobody outside has repeated it.
- **Not measured at all:** a flood at line rate on a real network card, because AWS forbids floods from its instances. More than 8 cores. Weeks of production load.

<a id="deliberately-not-built"></a>

### 13.2 Deliberately not built

- **Moving packets (katran, glb-director) or requests (Envoy, HAProxy, pingora).** gslbd decides where a client goes. Put one of those behind its answers.
- **Zone transfers, delegations, CNAME and wildcards.** A steered name has none of them. Another server can hold the rest of the zone.
- **A Kubernetes operator.** A controller can send readiness through the reports API. That controller is not written.
- **VRRP, CARP and BFD.** keepalived, BIRD and FRR do this on the host. gslbd gives them `/readyz` and routes.
- **A BGP speaker.** Embedding GoBGP was measured: 23 MB and 144 modules, to win only the withdrawal of a process that hangs.
- **io_uring.** The default seccomp profile of Docker blocks it [[45]].
- **A configuration editor.** The file is the source of truth and is reviewed like code.
- **Measuring round-trip times.** Most resolvers do not answer pings, and an anycast resolver answers from another place than the one that asked. Write what you measure into a GeoIP database with a `region` field.

### 13.3 What comes next

In the order of the risk that each removes, divided by its work.

1. **A review by somebody else.** One person writes and maintains this. No measurement replaces a second reader.
2. **A flood at line rate, other network cards, more than 8 cores.** This needs hardware whose owner allows it.
3. **A table for sticky domains with many backends** (section 10.1). Answers change about once a second and queries come a million times as often, so the choice can be computed in advance.
4. **Handing the AF_XDP sockets to the new process,** so that an upgrade does not interrupt the card in zero-copy mode.

### 13.4 Conclusion

The four questions of section 1.2 have these answers.

**Correctness.** A backend is judged down by a rule whose speed and false alarms are computed and not guessed, and the computation held over the internet. A partition cannot take a backend out alone, because a
majority of nodes has to agree.

**Cost.** An answer costs about 5 µs of CPU time, and nearly all of it is the kernel's. The program itself needs 0.1 µs. So its language matters little, and the way of the packet matters a lot: leaving out the network stack halves the
cost, and leaving out the copy halves it again. What remains for a user to feel is the distance, and no server changes that.

**Abuse.** The mechanisms against reflection, floods and expensive queries are standard. Measuring them against each other found two ways to silence the server that had been in three releases. Both are fixed and published.

**Evidence.** Each claim here names its test or its measurement, and says when there is none. Several earlier claims did not survive that rule, among them that a zero-loss upgrade loses nothing in every configuration. This is
the best argument for the rule.

# Part IV. Operation

<a id="run"></a>

## 14. Operation

### 14.1 Start

```sh
go build -o gslbd ./cmd/gslbd
./gslbd -check -config examples/gslb.yaml   # validate, and print what each health check promises
./gslbd -config examples/gslb.yaml
dig @127.0.0.1 -p 5353 app.gslb.example.com A
```

For the XDP filter run `make bpf` first, which needs Docker. Without it a configuration with `xdp` in it does not start. The
image and the release files have it.

| To run it on | Use |
|---|---|
| A host | [deploy/gslbd.service](deploy/gslbd.service) |
| One container | [deploy/compose.yaml](deploy/compose.yaml) |
| Kubernetes | [deploy/kubernetes/gslbd.yaml](deploy/kubernetes/gslbd.yaml), and [docs/cloud-native.md](docs/cloud-native.md) |

An annotated configuration is in [examples/gslb.yaml](examples/gslb.yaml). `gslbd -geoip <address>` prints the region that a client is steered to, and why.

### 14.2 Reload and upgrade

**Reload:** `kill -HUP <pid>`. The new configuration applies as a whole, or it is refused and logged. Targets that did not change keep their health. With
`lifecycle.watch_interval` it happens by itself when the file changes. The last five configurations stay loaded. `GET /api/v1/config/generations` lists them, and
`POST /api/v1/config/use?generation=N` goes back to one.

**Upgrade (Linux):** replace the binary, then `kill -USR2 <pid>`.

1. The running process starts the new binary and gives it the sockets for DNS and for the admin interface.
2. Both serve the same sockets until the new one is ready.
3. The old one answers what it has read, and ends.

Nothing is bound again, so no query is lost. An XDP program is passed on in the same way. If the new binary does not start, the old one goes on. The process id changes, so systemd needs `NotifyAccess` or a PID file. In
Kubernetes, replace pods instead.

There are two exceptions. An upgrade *from* v0.4.0 or older with `xdp` on loses some 50 ms of traffic, because those versions take their program off first. And with the bypass in
zero-copy mode each upgrade interrupts the network card (section 10.8). Take the node out of the anycast before either.

### 14.3 The admin interface

It listens on `127.0.0.1:9353`.

| Read | |
|---|---|
| `/` | The operator page: each domain and backend, what DNS does with it and why |
| `/metrics`, `/healthz`, `/readyz` | Metrics, liveness through the DNS sockets, readiness |
| `/api/v1/status` | Everything as JSON. 2.5 MB for 10,000 backends, 75 KB compressed |
| `/api/v1/votes` | What peers read for the vote |
| `/api/v1/log`, `/debug/pprof/` | The query log, profiles |

A write needs `lifecycle.admin_token` (or `GSLBD_ADMIN_TOKEN`) and comes from loopback. Each accepted change is logged with who made it, the address, and the value before and after.

### 14.4 Overrides

`PUT /api/v1/pins/<address>?state=auto|up|drain|down&weight=<percent>`. A parameter left out keeps its value.

| State | Effect |
|---|---|
| `drain` | Never answered, not even when a domain fails open. Does not count for `up_threshold` |
| `down` | As if its probe failed. Good to rehearse a failover |
| `up` | Answered whatever the probe says |
| `auto` | Back to the probe |

`weight` is a percentage, 0 to 1,000, of the configured weight. `gslb_backends_reweighted` counts the addresses that are not at 100%, so that a forgotten one can alert. With `lifecycle.pins_file` they
survive a restart. `was_state` and `was_weight` make a change fail with 409 when somebody else was faster.

### 14.5 Reports

`PUT /api/v1/reports/<address>?capacity=<0..100>&ttl=<1s..1h>` says how much of its weight a backend can serve now.

- 0 takes it out, although its probe passes. A report cannot bring back a backend whose probe fails.
- It holds for `ttl`. Renew it at a third of that. When it ends, the probe decides again.
- It is no vote. One vote of two is no majority, so a pod that is not ready would stay in the answers.
- An operator's `up` overrules it. If all backends are reported down, a domain that fails open answers them all.
- Reports live in the memory of one process and are not shared between nodes.

### 14.6 Several nodes

`health.peers` lists the admin URLs of the others. A backend then goes down when a majority of all nodes says so.

With `health.share_overrides: true` an override set on one node holds on all. A node reads its peers once a second, and once before its first answer, for which it waits up to
3 seconds. All nodes need the same admin token of at least 32 characters (`openssl rand -hex 16`). It is never sent. A peer proves that it has it.

### 14.7 Records and error reports

```yaml
records:
  - {name: app.gslb.example.com, type: HTTPS, ttl: 300, data: ['1 . alpn="h2,h3"']}
  - name: _sip._tcp.gslb.example.com
    type: SRV
    data:
      - "10 50 5060 eu.gslb.example.com."
      - "20 50 5060 us.gslb.example.com."
```

Names are written in full. When `eu.gslb.example.com` is a domain here and none of its backends is up, the first SRV record is left out.

`error_reports: er.ops.example.net` in a zone asks resolvers to report there when it does not resolve or validate (RFC 9567). When that name lies in another, unsigned zone of the same configuration,
gslbd takes the reports itself.

### 14.8 CUE

A configuration can be written in CUE, where a comprehension makes a domain for each service and a backend for each site ([examples/gslb.cue](examples/gslb.cue)). Both forms are checked against
one schema, which also works without gslbd: `cue vet -d '#Config' internal/config/schema.cue gslb.yaml`.

### 14.9 Addresses and anycast

A wildcard bind (`:53`) is safe on Linux, because a reply leaves from the address that was asked. Elsewhere, list the addresses.

`anycast: {prefixes: [192.0.2.53/32], table: 100}` keeps a route to each prefix in kernel table 100 while gslbd is ready and answers its own query. The host's BGP daemon exports that table.

- The routes are withdrawn after 3 failed self-checks, at once when gslbd is not ready, and first of all on `SIGTERM`, so that resolvers move away during `shutdown_delay`.
- They go through a TUN device that exists only while the process does. `SIGKILL` and the OOM killer withdraw them too.
- An upgrade announces from the new process before the old one withdraws.
- A process that hangs keeps its routes. A liveness probe on `/healthz` has to end it.
- The service addresses belong on `lo`. gslbd needs `CAP_NET_ADMIN` and `/dev/net/tun`.

For BIRD 2, as in `TestChaosAnycastBGP`:

```text
protocol kernel gslb {
    kernel table 100;
    learn;           # routes gslbd adds
    scan time 1;
    ipv4 { import all; export none; };
}
protocol bgp upstream {
    local 10.0.0.1 as 65001;
    neighbor 10.0.0.2 as 65000;
    ipv4 { import none; export where proto = "gslb"; };
}
```

FRR does the same with `ip import-table 100` in zebra and `redistribute table 100` in bgpd.

### 14.10 For the most queries per second

In this order. Zero-copy gives a lot but comes late, because it needs a driver from outside of Linux:

1. **Turn on the bypass.** `xdp: {interface: eth0, mode: native, bypass: true}`, with `dns.max_udp_size` at 1452 or less and the MTU at 1500. It doubles the rate. Read first what the host's
   firewall no longer sees ([docs/xdp.md](docs/xdp.md#10-the-bypass)).
2. **One receive queue for each CPU,** as far as the card has them: `ethtool -L eth0 combined 8`. On AWS, a `c6in.4xlarge` needs `EnaQueueCount=16` at launch to have more than 8, and XDP gets half of them.
3. **Stop `irqbalance`** and give queue $`i`$ to CPU $`i`$. When there are half as many queues as CPUs, give it to the second thread of the same core. That is worth another 21% on 8 cores.
4. **Zero-copy,** if the driver has it. The log says so at the start. On AWS it needs Amazon's own `ena` driver, and gives one core 1.9 times as much again.
5. **Leave half of it unused** (chapter 12).

Without the bypass there is nothing to set. Look at `gslb.dns.helped`: a high share says that the card spreads packets unevenly.

## 15. Releases

The current release is `v0.5.0`. [CHANGELOG.md](CHANGELOG.md) says what each one changes. While the major version is 0, configuration and metrics can still change.

A tag on `main` publishes a release. The workflow builds one image and copies the binaries out of it, so the tarball and the container are the same program. The binaries are static. On amd64 they run on every x86-64
host, because the query path has no use for newer instructions. Platforms are `linux/amd64`, `linux/arm64` and `linux/s390x`, which are those of the Red Hat base image.

From v0.4.0 on, image and files are signed, with provenance that says which commit and workflow built them. [Verify a release](docs/cloud-native.md#verify-a-release) has the commands. The image is
`ghcr.io/bulzn/gslbd:0.5.0`. Pin its digest. There is no `latest`, because a tag that moves is not a version.

# Appendices

## Appendix A. What it does

A test covers each line. What is missing is in [section 13.2](#132-deliberately-not-built).

**DNS.** Authoritative over UDP and TCP, IPv4 and IPv6, with correct negative answers, EDNS, truncation and fallback to TCP. Client Subnet with the right scope. Cookies, extended errors, NSID, keepalive.
DNSSEC with online signatures, NSEC, CDS, CSYNC and rollover of both kinds of keys. SRV, NAPTR, HTTPS, SVCB, CAA, TXT, TLSA and other plain records that follow health. Error reporting in both roles. The matrix of standards, with the
test for each, is in [docs/compliance.md](docs/compliance.md).

**Choosing.** Round robin, weights, failover, geography from networks or a GeoIP database (MaxMind, IPinfo or your own), ordered fallback regions, sticky clients, an up threshold, fail open, slow start, a warm standby.

**Health.** Probes over TCP, UDP, HTTP, HTTPS and DNS, with jitter, a limit on probes at once, and one probe for a target that several domains share. Two detectors. A vote between nodes. Capacity reports.
Probes that ran late because gslbd itself was frozen do not count.

**Operation.** Reload and upgrade without losing a query. Overrides, also shared between nodes. An operator page. Configuration in YAML or CUE with one schema and errors that name the line. Generations. Anycast through the host's BGP daemon. A query log,
dnstap, OpenTelemetry, Prometheus and OpenMetrics.

**Defence.** Response rate limiting. The XDP filter. The bypass. Limits on TCP connections in total and for each source. Queries that waited too long are dropped.

**Supply chain.** A static image on a hardened base with a FIPS 140-3 module, running without root. Signed releases with provenance, bills of materials and VEX.

## Appendix B. Metrics

In Prometheus the dots become underscores, and counters end in `_total`: `gslb_dns_queries_total`.

| Metric | Attributes | Series |
|---|---|---|
| `gslb.dns.queries` | `dns.rcode`, `network.transport` | 16 |
| `gslb.dns.dropped` | `reason`: malformed, response, tcp_capacity, stale, send_buffer, send_error, signing, receive_ring | 8 |
| `gslb.dns.ratelimited` | `action`: drop, slip, badcookie | 3 |
| `gslb.dns.truncated`, `gslb.dns.no_backend` | none | 2 |
| `gslb.dns.helped`: answered by another CPU than the one that received them. A high share means that the network card spreads packets unevenly | none | 1 |
| `gslb.dns.queue.delay`: time in the socket buffer. Queries that take the bypass are not in it | none | 1 |
| `gslb.dns.error_reports`: what resolvers reported. Any `dnssec` deserves an alert | `error`: dnssec, network, other | 3 |
| `gslb.health.checks` | `result`: success, failure, local_error | 3 |
| `gslb.health.check.duration`, `gslb.health.targets` | none | 2 |
| `gslb.backends`, `gslb.domains` | `state` | 5 |
| `gslb.backends.pinned`, `gslb.backends.reported`, `gslb.backends.reweighted`: what an operator or a report has changed | `state` | 6 |
| `gslb.quorum.peer_reads`, `gslb.override.peer_reads` | `result`: ok, failed | 4 |
| `gslb.config.info`, always 1. Alert on `count(count by (digest) (gslb_config_info)) > 1`: nodes that should answer alike do not | `digest` | 1 |
| `gslb.config.generation`, `gslb.config.reloads` | `result` | 3 |
| `gslb.querylog.readers`, `gslb.querylog.dropped` | `stage`: batch, line | 3 |
| `go.memory.*`, `go.goroutine.count`, `go.processor.limit`, `go.config.gogc` | none | 8 |

That makes 69. These come on top when the feature is on:

| Metric | Attributes | Series |
|---|---|---|
| `gslb.xdp.packets` | `action`: pass, drop_rate, drop_invalid, exempt, pass_cookie, drop_unverified | 6 |
| `gslb.anycast.announced`, `gslb.anycast.changes` | none | 2 |
| `gslb.dnstap.connected`, `gslb.dnstap.frames` | `result`: sent, dropped | 3 |

## Appendix C. The repository

| Path | Contents |
|---|---|
| [cmd/gslbd/](cmd/gslbd/) | The daemon: signals, reload, upgrade |
| [internal/config/](internal/config/) | Configuration, defaults, schema |
| [internal/state/](internal/state/) | The snapshot and the choice of backends |
| [internal/health/](internal/health/), [internal/qos/](internal/qos/) | Probes and verdicts, and the mathematics of the detectors |
| [internal/dnsserver/](internal/dnsserver/) | Wire format, UDP, TCP, readers and the bypass |
| [internal/dnssec/](internal/dnssec/) | Signing, key files, NSEC, CDS, CSYNC |
| [internal/rrl/](internal/rrl/) | Response rate limiting |
| [internal/xdpfilter/](internal/xdpfilter/) | The XDP program in C and its loader |
| [internal/admin/](internal/admin/) | The admin interface and the operator page |
| [internal/telemetry/](internal/telemetry/), [internal/querylog/](internal/querylog/), [internal/dnstap/](internal/dnstap/) | Metrics, query log, dnstap |
| [internal/geoip/](internal/geoip/), [internal/anycast/](internal/anycast/) | GeoIP tables, routes |
| [internal/sim/](internal/sim/) | Deterministic simulation |
| [e2e/](e2e/) | Tests that run the real binary |
| [scripts/](scripts/) | Builds, and the tools behind the measurements |
| [deploy/](deploy/), [Dockerfile](Dockerfile), [examples/](examples/) | Installation |

| Document | Answers |
|---|---|
| [docs/measurements.md](docs/measurements.md) | Every measurement in full, and how to repeat it |
| [docs/xdp.md](docs/xdp.md) | The filter and the bypass: requirements, sizes, limits |
| [docs/threat-model.md](docs/threat-model.md) | Who can do what to the server, and what is left over |
| [docs/compliance.md](docs/compliance.md) | Standards, each with its test |
| [docs/cloud-native.md](docs/cloud-native.md) | Containers, Kubernetes, supply chain, how to verify a release |
| [docs/licenses.md](docs/licenses.md) | Licenses of everything that is linked or shipped |
| [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [MAINTAINERS.md](MAINTAINERS.md) | Reporting a vulnerability, making a change, who has access |

## Appendix D. Where the code came from

The tree began from Google Seesaw. That code is gone, and its license with it.

OpenGSLB is AGPL-3.0 or commercial, katran is GPL-2.0, Demikernel is MIT. From gdnsd 4, the core is MIT and its tests and older plugins are GPL-3.0 or later. Ideas and published behaviour were reused from all of them. No code was
copied. HAProxy, NGINX and Vinyl Cache were treated in the same way.

# References

1. Vixie, Schryver. *DNS Response Rate Limiting.* ISC-TN-2012-1. https://ftp.isc.org/isc/pubs/tn/isc-tn-2012-1.txt
2. AWS. *How Route 53 determines whether a health check is healthy.* https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-failover-determining-health-of-endpoints.html
3. Eisenbud et al. *Maglev, A Fast and Reliable Software Network Load Balancer.* NSDI 2016. https://www.usenix.org/system/files/conference/nsdi16/nsdi16-paper-eisenbud.pdf
4. Lewandowski. *Load Balancing at the Frontend.* Site Reliability Engineering, chapter 19, Google. https://sre.google/sre-book/load-balancing-frontend/
5. Forero Cuervo. *Load Balancing in the Datacenter.* Site Reliability Engineering, chapter 20, Google. https://sre.google/sre-book/load-balancing-datacenter/
6. Chen, Toueg, Aguilera. *On the Quality of Service of Failure Detectors.* IEEE Transactions on Computers 51(5):561-580, 2002. https://doi.org/10.1109/TC.2002.1004595
7. Hayashibara et al. *The φ Accrual Failure Detector.* SRDS 2004. https://doi.org/10.1109/RELDIS.2004.1353004
8. Das, Gupta, Motivala. *SWIM.* DSN 2002. https://www.cs.cornell.edu/projects/Quicksilver/public_pdfs/SWIM.pdf
9. Dadgar, Phillips, Currey. *Lifeguard.* 2018. https://arxiv.org/abs/1707.00788
10. Page. *Continuous Inspection Schemes.* Biometrika 41(1/2):100-115, 1954. https://doi.org/10.1093/biomet/41.1-2.100
11. Lorden. *Procedures for Reacting to a Change in Distribution.* Annals of Mathematical Statistics 42(6):1897-1908, 1971. https://doi.org/10.1214/aoms/1177693055
12. Moustakides. *Optimal Stopping Times for Detecting Changes in Distributions.* Annals of Statistics 14(4):1379-1387, 1986. https://doi.org/10.1214/aos/1176350164
13. Gilbert. *Capacity of a Burst-Noise Channel.* Bell System Technical Journal 39(5):1253-1265, 1960. https://doi.org/10.1002/j.1538-7305.1960.tb03959.x
14. Elliott. *Estimates of Error Rates for Codes on Burst-Noise Channels.* Bell System Technical Journal 42(5):1977-1997, 1963. https://doi.org/10.1002/j.1538-7305.1963.tb00955.x
15. Yajnik, Moon, Kurose, Towsley. *Measurement and Modelling of the Temporal Dependence in Packet Loss.* IEEE INFOCOM 1999. https://doi.org/10.1109/INFCOM.1999.749301
16. Huang et al. *Gray Failure, The Achilles' Heel of Cloud-Scale Systems.* HotOS 2017. https://doi.org/10.1145/3102980.3103005
17. Rizzo. *netmap.* USENIX ATC 2012. https://www.usenix.org/system/files/conference/atc12/atc12-final186.pdf
18. Pesterev, Strauss, Zeldovich, Morris. *Improving Network Connection Locality on Multicore Systems.* EuroSys 2012. https://doi.org/10.1145/2168836.2168870
19. Prekas, Kogias, Bugnion. *ZygOS: Achieving Low Tail Latency for Microsecond-scale Networked Tasks.* SOSP 2017. https://doi.org/10.1145/3132747.3132780
20. Cai, Karsten. *Kernel vs. User-Level Networking: Don't Throw Out the Stack with the Interrupts.* Proceedings of the ACM on Measurement and Analysis of Computing Systems 7(3), 2023. https://doi.org/10.1145/3626780
21. Høiland-Jørgensen et al. *The eXpress Data Path.* CoNEXT 2018. https://doi.org/10.1145/3281411.3281443
22. Peltan (CZ.NIC). *DNS response rate speedup using XDP.* DNS-OARC 2020.
23. CENGN/CIRA. *XDP-accelerated Knot DNS.* DNS-OARC 36, 2021.
24. PowerDNS. *Improving DNSdist performance with AF_XDP.* 2024. https://blog.powerdns.com/improving-dnsdist-performance-with-af_xdp
25. NLnet Labs. *Experimental support for AF_XDP sockets in NSD.* 2025. https://blog.apnic.net/2025/08/04/experimental-support-for-af_xdp-sockets-in-nsd/
26. Peters, Toorop, Hendriks. *XDP-based DNS hot cache.* NLnet Labs, 2024. https://nlnetlabs.nl/downloads/publications/report_xdp-based-dns-hot-cache_2024-02-14.pdf
27. Kaffes, Chong, Humphries, Belay, Mazières, Kozyrakis. *Shinjuku: Preemptive Scheduling for µsecond-scale Tail Latency.* NSDI 2019. https://www.usenix.org/conference/nsdi19/presentation/kaffes
28. Demoulin, Fried, Pedisich, Kogias, Loo, Phan, Zhang. *When Idling is Ideal: Optimizing Tail-Latency for Heavy-Tailed Datacenter Workloads with Perséphone.* SOSP 2021. https://doi.org/10.1145/3477132.3483571
29. Zhang et al. *The Demikernel Datapath OS Architecture for Microsecond-scale Datacenter Systems.* SOSP 2021. https://doi.org/10.1145/3477132.3483569
30. Shapiro, Preguiça, Baquero, Zawirski. *Conflict-Free Replicated Data Types.* SSS 2011. https://doi.org/10.1007/978-3-642-24550-3_29
31. Demers et al. *Epidemic Algorithms for Replicated Database Maintenance.* PODC 1987. https://doi.org/10.1145/41840.41841
32. Lamport. *Time, Clocks, and the Ordering of Events in a Distributed System.* Communications of the ACM 21(7):558-565, 1978. https://doi.org/10.1145/359545.359563
33. Kulkarni, Demirbas, Madappa, Avva, Leone. *Logical Physical Clocks.* OPODIS 2014. https://doi.org/10.1007/978-3-319-14472-6_2
34. Madow. *On the Theory of Systematic Sampling, II.* Annals of Mathematical Statistics 20(3):333-354, 1949. https://doi.org/10.1214/aoms/1177729988
35. Thaler, Ravishankar. *Using Name-Based Mappings to Increase Hit Rates.* IEEE/ACM ToN, 1998. https://doi.org/10.1109/90.663936
36. Schindelhauer, Schomaker. *Weighted Distributed Hash Tables.* SPAA 2005. https://forum.cone.informatik.uni-freiburg.de/pubs/WDHT.pdf
37. Lamping, Veach. *A Fast, Minimal Memory, Consistent Hash Algorithm.* 2014. https://arxiv.org/abs/1406.2294
38. Walker. *An Efficient Method for Generating Discrete Random Variables with General Distributions.* ACM TOMS, 1977. https://doi.org/10.1145/355744.355749
39. Mendelson et al. *AnchorHash, A Scalable Consistent Hash.* 2020. https://arxiv.org/abs/1812.09674
40. The Go Programming Language Specification, floating-point operators, an implementation may fuse a multiply and an add into one operation. https://go.dev/ref/spec#Floating_point_operators
41. Wald. *Sequential Tests of Statistical Hypotheses.* Annals of Mathematical Statistics 16(2):117-186, 1945. https://doi.org/10.1214/aoms/1177731118
42. Karlin, Manasse, Rudolph, Sleator. *Competitive Snoopy Caching.* Algorithmica 3:79-119, 1988. https://doi.org/10.1007/BF01762111
43. ITU-T I.371 (GCRA). Summary, https://en.wikipedia.org/wiki/Generic_cell_rate_algorithm
44. Sury, Toorop, Eastlake, Andrews. *Interoperable Domain Name System (DNS) Server Cookies.* RFC 9018, 2021. https://www.rfc-editor.org/rfc/rfc9018
45. moby PR #46762 (io_uring blocked by default seccomp). https://github.com/moby/moby/pull/46762

[1]: https://ftp.isc.org/isc/pubs/tn/isc-tn-2012-1.txt
[2]: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-failover-determining-health-of-endpoints.html
[3]: https://www.usenix.org/system/files/conference/nsdi16/nsdi16-paper-eisenbud.pdf
[4]: https://sre.google/sre-book/load-balancing-frontend/
[5]: https://sre.google/sre-book/load-balancing-datacenter/
[6]: https://doi.org/10.1109/TC.2002.1004595
[7]: https://doi.org/10.1109/RELDIS.2004.1353004
[8]: https://www.cs.cornell.edu/projects/Quicksilver/public_pdfs/SWIM.pdf
[9]: https://arxiv.org/abs/1707.00788
[10]: https://doi.org/10.1093/biomet/41.1-2.100
[11]: https://doi.org/10.1214/aoms/1177693055
[12]: https://doi.org/10.1214/aos/1176350164
[13]: https://doi.org/10.1002/j.1538-7305.1960.tb03959.x
[14]: https://doi.org/10.1002/j.1538-7305.1963.tb00955.x
[15]: https://doi.org/10.1109/INFCOM.1999.749301
[16]: https://doi.org/10.1145/3102980.3103005
[17]: https://www.usenix.org/system/files/conference/atc12/atc12-final186.pdf
[18]: https://doi.org/10.1145/2168836.2168870
[19]: https://doi.org/10.1145/3132747.3132780
[20]: https://doi.org/10.1145/3626780
[21]: https://doi.org/10.1145/3281411.3281443
[22]: #references
[23]: #references
[24]: https://blog.powerdns.com/improving-dnsdist-performance-with-af_xdp
[25]: https://blog.apnic.net/2025/08/04/experimental-support-for-af_xdp-sockets-in-nsd/
[26]: https://nlnetlabs.nl/downloads/publications/report_xdp-based-dns-hot-cache_2024-02-14.pdf
[27]: https://www.usenix.org/conference/nsdi19/presentation/kaffes
[28]: https://doi.org/10.1145/3477132.3483571
[29]: https://doi.org/10.1145/3477132.3483569
[30]: https://doi.org/10.1007/978-3-642-24550-3_29
[31]: https://doi.org/10.1145/41840.41841
[32]: https://doi.org/10.1145/359545.359563
[33]: https://doi.org/10.1007/978-3-319-14472-6_2
[34]: https://doi.org/10.1214/aoms/1177729988
[35]: https://doi.org/10.1109/90.663936
[36]: https://forum.cone.informatik.uni-freiburg.de/pubs/WDHT.pdf
[37]: https://arxiv.org/abs/1406.2294
[38]: https://doi.org/10.1145/355744.355749
[39]: https://arxiv.org/abs/1812.09674
[40]: https://go.dev/ref/spec#Floating_point_operators
[41]: https://doi.org/10.1214/aoms/1177731118
[42]: https://doi.org/10.1007/BF01762111
[43]: https://en.wikipedia.org/wiki/Generic_cell_rate_algorithm
[44]: https://www.rfc-editor.org/rfc/rfc9018
[45]: https://github.com/moby/moby/pull/46762

# License

Copyright (C) 2026 BulzN. The notice is in [COPYRIGHT](COPYRIGHT). The terms
are the GNU Affero General Public License, version 3, in [LICENSE](LICENSE).

A company may run the unmodified program in private. That use does not
require them to publish the source, and it does not put the author's name
on a status page. The AGPL does not work that way, and a private clause
demanding a marketing credit would not be a free software license. Counsel
would then have a reason to forbid the dependency, and the work would be
used by nobody.

What a company cannot do is give a copy to someone else with the copyright
notice removed, or run a modified gslbd for other people and keep the
changes private. Every copy keeps [COPYRIGHT](COPYRIGHT). A modified
version that other people reach over the network must offer them the
source. That duty is section 13 of the AGPL. It is the mechanism that
keeps the work attached to its author when a company builds on it.

The licenses of the linked modules, the build tools, the XDP program's
kernel license string and the container images are in
[docs/licenses.md](docs/licenses.md). Read that before you redistribute.
