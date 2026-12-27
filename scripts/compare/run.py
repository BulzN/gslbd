#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compares builds and modes of gslbd, gdnsd, Knot DNS and NSD over a network, with dnsperf.

    run.py --server root@S --target ADDR --clients root@A,root@B --out results.jsonl \\
           --servers gslbd,gslbd-bypass,gdnsd,knot,nsd --cores 1,4 --work a,nx --rounds 5

The server host has servers.sh and ./gslbd and has run "servers.sh setup". The
clients have dnsperf. ADDR is the server's address as the clients see it.

One server runs at a time. Every round takes every combination of server and
cores once, in a new random order, so that what drifts on a cloud host hits all
of them. dnsperf keeps a fixed number of queries open and waits for the answers,
so this is a load test and not a flood. With --rates it also sends A queries at
these rates, in all and per second, and records how long the answers took.

Each measurement is one line in the output file. "run.py --out FILE" without
--server only prints what is in it: for each server the mean, its spread, its
ratio to the first server with the 95% interval, and the CPU time per query, of
all CPUs, the kernel's work included.
"""
import argparse, collections, concurrent.futures as cf, json, math, random, re, statistics as st, subprocess, time

PORT = {"gdnsd": 5302, "knot": 5303, "knot-xdp": 5303, "nsd": 5304}  # gslbd: 5301
WORK = {"a": "A record", "nx": "missing name", "a-do": "A record, signed", "nx-do": "missing name, signed", "w": "one of 3 by weight"}

SETUP = r"""
mkdir -p compare; cd compare
python3 - <<'P'
import random
w = lambda f, l: open(f, 'w').write(''.join(x + '.bench.test A\n' for x in l))
n = list(range(1000)); random.shuffle(n)
w('q.a', [f'n{i}' for i in n]); w('q.w', [f'w{i}' for i in n]); w('q.nx', [f'x{random.randrange(10**9)}' for _ in range(100000)])
P
"""


def serves(server, work):
    return not (server == "gdnsd" and work.endswith("-do")) and not (server.split("-")[0] in ("knot", "nsd") and work == "w")


SSH = []


def ssh(host, cmd, data=b""):
    # One connection for all commands, so that each starts within a millisecond or two.
    opts = ["-o", "BatchMode=yes", "-o", "ControlMaster=auto", "-o", "ControlPersist=120", "-o", "ControlPath=~/.ssh/run-%C", *SSH]
    return subprocess.run(["ssh", *opts, host, cmd], input=data, stdout=subprocess.PIPE, check=True).stdout.decode()


def quantiles(hist, ps):
    """Percentiles in microseconds of {upper end of a bucket: count}."""
    total, seen, out, todo = sum(hist.values()), 0, {}, sorted(ps)
    for us in sorted(hist):
        seen += hist[us]
        while todo and seen >= todo[0] * total:
            out[f"p{100 * todo.pop(0):g}"] = us
    return out


def measure(a, pool, server, work, rate):
    """Runs one load from all clients at once and returns what it found."""
    load = f"-Q {rate // len(a.clients)} -q 1000 -O latency-histogram" if rate else f"-q {a.open}"
    cmd = (f"cd compare; timeout {a.secs + 4} dnsperf -s {a.target} -p {PORT.get(server, 5301)} -d q.{work.split('-')[0]} -l {a.secs}"
           f" -T {a.threads} -c 64 -t 1{' -D' if work.endswith('-do') else ''} {load}")
    # user nice system idle iowait irq softirq, in 1/100 s, of all CPUs, over the middle of the run
    busy = pool.submit(ssh, a.server, f"sleep .7; sed -n 1p /proc/stat; sleep {a.secs - 1.2}; sed -n 1p /proc/stat")
    outs = [f.result() for f in [pool.submit(ssh, c, cmd) for c in a.clients]]
    before, after = ([int(v) for v in l.split()[1:9]] for l in busy.result().splitlines())
    d = [y - x for x, y in zip(before, after)]
    num = lambda pattern: sum(float(re.search(pattern, o)[1]) for o in outs)
    r = {"qps": num(r"Queries per second:\s+([\d.]+)"), "lost": int(num(r"Queries lost:\s+(\d+)")),
         "busy": (sum(d) - d[3] - d[4]) / 100 / (a.secs - 1.2), "softirq": d[6] / 100 / (a.secs - 1.2)}
    if rate:
        hist = collections.Counter()
        for o in outs:
            for to, n in re.findall(r"^\s+[\d.]+ - ([\d.]+):\s+(\d+)$", o, re.M):
                hist[round(float(to) * 1e6)] += int(n)
        r |= quantiles(hist, (0.5, 0.9, 0.99, 0.999))
    return r


def run(a):
    with cf.ThreadPoolExecutor(len(a.clients) + 1) as pool, open(a.out, "a") as out:
        list(pool.map(lambda h: ssh(h, SETUP), a.clients))
        for n in range(a.rounds):
            todo = [(s, c) for s in a.servers for c in a.cores]
            random.shuffle(todo)
            for s, c in todo:
                started = ssh(a.server, f"{a.env} {a.dir}/servers.sh start {s} {c}").strip()
                print(started, flush=True)
                if not started.endswith("open"):
                    raise SystemExit(f"{s} did not start")
                loads = [(w, 0) for w in a.work if serves(s, w)] + [("a", r) for r in a.rates]
                random.shuffle(loads)
                for w, rate in loads:
                    r = {"server": s + a.suffix, "cores": c, "work": w, "rate": rate, "round": n, "at": round(time.time())}
                    r |= measure(a, pool, s, w, rate)
                    out.write(json.dumps(r) + "\n")
                    out.flush()
        ssh(a.server, f"{a.dir}/servers.sh stop")


def table(path):
    d = collections.defaultdict(lambda: collections.defaultdict(list))
    names = []
    for r in map(json.loads, open(path)):
        d[(r["cores"], r["rate"], r["work"])][r["server"]].append(r)
        if r["server"] not in names:
            names.append(r["server"])
    t95 = {1: 12.7, 2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31, 9: 2.26}  # Student's t, two-sided
    for (cores, rate, work), by in sorted(d.items()):
        print(f"\n{cores} cores, {WORK[work]}" + (f", {rate / 1e3:.0f}K/s asked" if rate else ""))
        base = None
        for s in names:
            if s not in by:
                continue
            q = [r["qps"] for r in by[s]]
            mean = lambda k: st.mean(r[k] for r in by[s])
            line = f"  {s:22} {st.mean(q) / 1e3:7.0f}K/s sd {100 * st.stdev(q) / st.mean(q) if len(q) > 1 else 0:4.1f}%  {mean('busy') / st.mean(q) * 1e9:6.0f} ns/query  {mean('busy'):4.1f} CPUs ({mean('softirq'):.1f} softirq)  lost {sum(r['lost'] for r in by[s])}"
            if rate:
                line += "  " + " ".join(f"{p} {st.median(r[p] for r in by[s]):.0f}" for p in ("p50", "p90", "p99", "p99.9")) + " us"
            elif base is None:
                base = q
            elif len(q) > 1 and len(base) > 1:
                x, y = [math.log(v) for v in q], [math.log(v) for v in base]
                m = st.mean(x) - st.mean(y)
                e = t95.get(min(len(x), len(y)) - 1, 2.0) * math.sqrt(st.variance(x) / len(x) + st.variance(y) / len(y))
                line += f"  {math.exp(m):.2f}x [{math.exp(m - e):.2f}, {math.exp(m + e):.2f}]"
            print(line)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ints = lambda s: [int(v) for v in s.split(",") if v]
    words = lambda s: [v for v in s.split(",") if v]
    p.add_argument("--out", required=True, help="results are added to this file")
    p.add_argument("--server", help="without it, only print what is in --out")
    p.add_argument("--target")
    p.add_argument("--clients", type=words)
    p.add_argument("--servers", type=words, default=["gslbd", "gdnsd", "knot", "nsd"])
    p.add_argument("--cores", type=ints, default=[1])
    p.add_argument("--work", type=words, default=list(WORK))
    p.add_argument("--rates", type=ints, default=[])
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--dir", default="compare", help="where servers.sh is on the server")
    p.add_argument("--env", default="", help="environment for servers.sh, such as IRQ_SHIFT=4")
    p.add_argument("--suffix", default="", help="added to the server's name in the results")
    p.add_argument("--secs", type=int, default=3)
    p.add_argument("--threads", type=int, default=8, help="dnsperf threads on each client")
    p.add_argument("--open", type=int, default=500, help="queries open at once on each client")
    p.add_argument("--ssh", default="", help="more options for ssh, such as '-i key'")
    a = p.parse_args()
    SSH.extend(a.ssh.split())
    if a.server:
        run(a)
    table(a.out)


if __name__ == "__main__":
    main()
