#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare gslbd binaries, and gdnsd if it is installed, on one Linux host.

Every server gets the same CPUs, dnsperf gets the others, and the kernel is told
which CPUs take the packets (receive packet steering on lo), as the interrupts of
a network card would. That is what decides how much a server gains from answering
on the CPU a packet arrived on. It is loopback: it ranks builds of one program, not
different servers, and says nothing about the rate a real network card allows.

    loopback.py --cpus 2 --arrive 0,1 old=./gslbd-old new=./gslbd

Run as root, on a host with nothing else to do. Needs dnsperf.
"""
import argparse, contextlib, os, random, re, shutil, statistics, subprocess, tempfile, time

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("servers", nargs="+", metavar="name=binary")
ap.add_argument("--cpus", type=int, default=2, help="CPUs for the server, from 0 on")
ap.add_argument("--arrive", default="0,1", help="CPUs that take the packets")
ap.add_argument("--clients", type=int, default=1000, help="client sockets")
ap.add_argument("--inflight", type=int, default=256, help="queries waiting for an answer at any time; a lost one keeps its place for 1 s, so compare only servers that lose none")
ap.add_argument("--runs", type=int, default=7)
ap.add_argument("--seconds", type=int, default=1, help="length of one run")
a = ap.parse_args()

total = os.cpu_count()
server_cpus, client_cpus = f"0-{a.cpus - 1}", f"{a.cpus}-{total - 1}"
if a.cpus >= total:
    ap.error(f"{total} CPUs, none left for dnsperf")
rps = "/sys/class/net/lo/queues/rx-0/rps_cpus"
tick = os.sysconf("SC_CLK_TCK")
work = tempfile.mkdtemp(prefix="loopback-")
names = [f"n{i}.bench.test" for i in range(1000)]


def write(name, text):
    path = os.path.join(work, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    return path


def gslbd(name, binary, port):
    cfg = write(name + ".yaml", f'listen: {{dns: ["127.0.0.1:{port}"], admin: "127.0.0.1:{port + 1000}"}}\n'
                "zones: [{name: bench.test, ns: [ns1.example.net, ns2.example.net]}]\ndomains:\n"
                + "".join(f'  - {{name: {n}, ttl: 60, backends: [{{addr: 192.0.2.{i % 250 + 1}}}]}}\n' for i, n in enumerate(names)))
    return [os.path.abspath(binary), "-config", cfg]


def gdnsd(port):
    write("gd/zones/bench.test", "@ 300 SOA ns1.example.net. hostmaster.example.net. 1 3600 600 604800 60\n@ 300 NS ns1.example.net.\n"
          + "".join(f"{n.split('.')[0]} 60 A 192.0.2.{i % 250 + 1}\n" for i, n in enumerate(names)))
    write("gd/config", f"options => {{ listen => 127.0.0.1:{port}, udp_threads => {a.cpus}, tcp_threads => 1, "
          f"run_dir => {work}/gd/run, state_dir => {work}/gd/state }}\n")
    os.makedirs(f"{work}/gd/run"), os.makedirs(f"{work}/gd/state")
    return ["gdnsd", "-c", f"{work}/gd", "start"]


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / tick


def run(port):
    out = subprocess.run(["taskset", "-c", client_cpus, "dnsperf", "-s", "127.0.0.1", "-p", str(port), "-d", queries, "-l", str(a.seconds),
                          "-c", str(a.clients), "-T", str(total - a.cpus), "-q", str(a.inflight), "-t", "1"], capture_output=True, text=True, check=True).stdout
    return (int(re.search(r"completed:\s+(\d+)", out)[1]), int(re.search(r"lost:\s+(\d+)", out)[1]))


queries = write("queries", "".join(n + " A\n" for n in names))
commands = {}
for spec in a.servers:
    name, _, binary = spec.partition("=")
    commands[name] = (gslbd(name, binary, 5400 + len(commands)), 5400 + len(commands))
if shutil.which("gdnsd"):
    commands["gdnsd"] = (gdnsd(5400 + len(commands)), 5400 + len(commands))

with open(rps) as f:
    before = f.read()
procs, results = {}, {n: [] for n in commands}
try:
    with open(rps, "w") as f:
        f.write(format(sum(1 << int(c) for c in a.arrive.split(",")), "x"))
    with open(rps) as f:
        if int(f.read().replace(",", ""), 16) != sum(1 << int(c) for c in a.arrive.split(",")):
            raise SystemExit(f"the kernel does not let all of CPU {a.arrive} take packets (isolcpus?)")
    for name, (command, _) in commands.items():
        procs[name] = subprocess.Popen(["taskset", "-c", server_cpus] + command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    for name, p in procs.items():
        if p.poll() is not None:
            raise SystemExit(f"{name} did not start: {' '.join(commands[name][0])}")
    for _ in range(a.runs):
        for name in random.sample(list(commands), len(commands)):  # a new order each round, so drift hits all alike
            c0 = cpu_seconds(procs[name].pid)
            done, lost = run(commands[name][1])
            results[name].append((done / a.seconds, (cpu_seconds(procs[name].pid) - c0) / done * 1e9, lost))
finally:
    for p in procs.values():
        p.terminate()
        p.wait()
    shutil.rmtree(work)
    with contextlib.suppress(OSError):  # with isolcpus the kernel clears it and still says EINVAL
        with open(rps, "w") as f:
            f.write(before)

print(f"{a.cpus} server CPUs, packets arrive on CPU {a.arrive}, {a.clients} clients, {a.runs} runs of {a.seconds} s, medians")
for name, r in results.items():
    rate = [x[0] for x in r]
    print(f"{name:10s} {statistics.median(rate) / 1e3:7.0f}K q/s  [{min(rate) / 1e3:.0f} to {max(rate) / 1e3:.0f}]"
          f"  {statistics.median(x[1] for x in r):5.0f} ns of CPU a query  {sum(x[2] for x in r)} lost")
