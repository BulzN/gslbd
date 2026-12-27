#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compares gslbd with gdnsd, Knot DNS and NSD over a network, with dnsperf.

    run.py --server root@S --target ADDR --clients root@A,root@B compare --cores 1 --rounds 10
    run.py --server root@S --target ADDR --clients root@A,root@B scale --max 8 --rounds 5

The server host has servers.sh, ./gslbd and has run "servers.sh setup". The
clients have dnsperf and a clock kept by NTP. ADDR is the server's address as
the clients see it.

Every round runs every pair of server and workload once, in a new random
order, so that what drifts on a cloud host hits all of them. All clients start
a run at the same moment. dnsperf keeps a fixed number of queries open and
waits for the answers, so this is a load test and not a flood.

compare prints the mean, the spread and the ratio to gslbd with its 95%
interval. scale prints the throughput of 1 to --max cores, in random order.
"""
import argparse, collections, io, json, math, random, re, statistics as st, subprocess, tarfile, time

PORT = dict(gslbd=5301, gdnsd=5302, knot=5303, nsd=5304)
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
RUN = r"""
cd compare; rm -rf out; mkdir out
while read -r at id secs cmd; do
  sleep $(python3 -c "import time; print(max(0, $at - time.time()))")
  timeout $((secs + 4)) $cmd > out/$id 2>&1 < /dev/null
done
tar cf - out
"""


def serves(server, work):
    return not (server == "gdnsd" and work.endswith("-do")) and not (server in ("knot", "nsd") and work == "w")


def ssh(host, cmd, data=b""):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", host, cmd], input=data, stdout=subprocess.PIPE, check=True).stdout


def measure(a, runs):
    """Runs [(server, work)] one after the other and returns the queries per second of each."""
    at, plan = time.time() + 5, []
    for i, (s, w) in enumerate(runs):
        plan.append(f"{at:.2f} {i} {a.secs} dnsperf -s {a.target} -p {PORT[s]} -d q.{w.split('-')[0]} -l {a.secs} -T {a.threads} -c 64 -q {a.open} -t 1{' -D' if w.endswith('-do') else ''}\n")
        at += a.secs + 1.2
    ps = [subprocess.Popen(["ssh", "-o", "BatchMode=yes", c, RUN], stdin=subprocess.PIPE, stdout=subprocess.PIPE) for c in a.clients]
    for p in ps:
        p.stdin.write("".join(plan).encode())
        p.stdin.close()
    qps, lost = [0.0] * len(runs), 0
    for p in ps:
        with tarfile.open(fileobj=io.BytesIO(p.stdout.read())) as t:
            for i in range(len(runs)):
                x = t.extractfile(f"out/{i}").read().decode()
                qps[i] += float(re.search(r"Queries per second:\s+([\d.]+)", x)[1])
                lost += int(re.search(r"Queries lost:\s+(\d+)", x)[1])
    return qps, lost


def compare(a):
    print(ssh(a.server, f"{a.dir}/servers.sh cores {a.cores}").decode().strip())
    runs = []
    for _ in range(a.rounds):
        r = [(s, w) for s in PORT for w in WORK if serves(s, w)]
        random.shuffle(r)
        runs += r
    qps, lost = measure(a, runs)
    d = collections.defaultdict(list)
    for k, q in zip(runs, qps):
        d[k].append(q)
    # Two-sided 95% points of Student's t for rounds - 1 degrees of freedom.
    t = {2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31, 9: 2.26}.get(a.rounds - 1, 2.0)
    for w, what in WORK.items():
        for s in PORT:
            v = d.get((s, w))
            if not v:
                continue
            line = f"{what:22} {s:6} {st.mean(v) / 1e3:6.0f}K/s"
            if len(v) > 1:
                line += f"  sd {100 * st.stdev(v) / st.mean(v):.1f}%"
                if s != "gslbd":
                    r = [math.log(g / x) for g, x in zip(d[("gslbd", w)], v)]
                    m, e = st.mean(r), t * st.stdev(r) / len(r) ** 0.5
                    line += f"  gslbd is {math.exp(m):.2f}x [{math.exp(m - e):.2f}, {math.exp(m + e):.2f}]"
            print(line)
    print(f"{lost} queries lost")
    return {f"{s} {w}": v for (s, w), v in d.items()}


def scale(a):
    d, order = collections.defaultdict(list), list(range(1, a.max + 1))
    random.shuffle(order)
    for n in order:
        print(ssh(a.server, f"{a.dir}/servers.sh cores {n}").decode().strip(), flush=True)
        d[n], _ = measure(a, [("gslbd", "a")] * a.rounds)
    one = st.mean(d[1])
    for n in sorted(d):
        m = st.mean(d[n])
        print(f"{n} cores {m / 1e3:6.0f}K/s  sd {100 * st.stdev(d[n]) / m if len(d[n]) > 1 else 0:.1f}%  {100 * m / one / n:.0f}% of linear")
    return d


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--server", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--clients", required=True, type=lambda s: s.split(","))
    p.add_argument("--dir", default="compare", help="where servers.sh is on the server")
    p.add_argument("--secs", type=int, default=3)
    p.add_argument("--threads", type=int, default=8, help="dnsperf threads on each client")
    p.add_argument("--open", type=int, default=500, help="queries open at once on each client")
    p.add_argument("--json", help="write every single result here")
    sub = p.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("compare")
    c.add_argument("--cores", type=int, default=1)
    c.add_argument("--rounds", type=int, default=10)
    s = sub.add_parser("scale")
    s.add_argument("--max", type=int, required=True)
    s.add_argument("--rounds", type=int, default=5)
    a = p.parse_args()
    for h in a.clients:
        ssh(h, SETUP)
    d = compare(a) if a.mode == "compare" else scale(a)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(d, f)


if __name__ == "__main__":
    main()
