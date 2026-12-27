#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Predicts what scripts/failover measures, and compares. Needs numpy.

    model.py timing kill.json ...
    model.py alarms --ports 21000-21449 --loss probe --from T --to T RTT:node.log ...
    model.py alarms --ports 22000-22449 --loss time  --from T --to T RTT:node.log ...

The prediction has no fitted parameter. It takes the settings of the check
(interval 2 s, timeout 1 s, rise 2, fall 3, constants below) and the round trip
to each node:

- A probe is a new TCP connection and a request, two round trips. A lost one
  takes the timeout, a refused one takes one round trip.
- The next probe starts an interval, +-10% uniform, after the last one ENDS.
- A fault comes at a moment that knows nothing of the probes, so the time to the
  next probe is the residual of a renewal process, and long gaps are hit more
  often than short ones.

timing reads the lines of "failover -mode kill" and tests every event and fault
with a two-sample Kolmogorov-Smirnov test against 200,000 simulated ones.
alarms counts the false downs in the logs of the nodes, on ports that lose 1% of
the probes: "probe" for the -lossy ports (bursts of 3 probes), "time" for
"-mode bursts" (outages of 6 s on average). T is in Unix seconds, RTT in ms.
"""
import argparse, collections, json, math
import numpy as np

INTERVAL, TIMEOUT, RISE, FALL = 2.0, 1.0, 2, 3
rng = np.random.default_rng(1)


def gap(n):
    return rng.uniform(0.9 * INTERVAL, 1.1 * INTERVAL, n)


def simulate(event, fault, rtt, n=200_000):
    """Seconds from the fault or the repair, at the backend, to the new verdict at the node."""
    bad = TIMEOUT if fault == "drop" else rtt
    before = gap(4 * n) + (2 * rtt if event == "down" else bad)  # the probe cycle that the event falls in
    before = rng.choice(before, n, p=before / before.sum())
    if event == "down":
        # A probe is good if its request arrives, 1.5 round trips after its start, before the fault.
        t = rng.uniform(0, 1, n) * before - 1.5 * rtt + FALL * bad
        return t + sum(gap(n) for _ in range(FALL - 1))
    # A probe is good if its SYN arrives after the repair.
    t = rng.uniform(0, 1, n) * before - 0.5 * rtt + RISE * 2 * rtt
    return t + sum(gap(n) for _ in range(RISE - 1))


def ks(a, b):
    a, b = np.sort(a), np.sort(b)
    x = np.concatenate([a, b])
    d = np.abs(np.searchsorted(a, x, "right") / len(a) - np.searchsorted(b, x, "right") / len(b)).max()
    z = d * math.sqrt(len(a) * len(b) / (len(a) + len(b)))
    return d, min(1.0, 2 * sum((-1) ** (k - 1) * math.exp(-2 * k * k * z * z) for k in range(1, 101))) if z > 0.2 else 1.0


def timing(a):
    rows, tests = [json.loads(line) for f in a.files for line in open(f)], []
    for fault in ("drop", "close"):
        for event in ("down", "up"):
            seen, want = [], []
            for node in sorted({r["node"] for r in rows}):
                c = [r for r in rows if (r["node"], r["fault"], r["event"]) == (node, fault, event)]
                if c:
                    seen.append(np.array([r["secs"] for r in c]))
                    want.append(simulate(event, fault, float(np.median([r["rtt"] for r in c]))))
            if not seen:
                continue
            s, m = np.concatenate(seen), np.concatenate(want)
            d, p = ks(s, m)
            tests.append((p, fault, event))
            print(f"{fault:5} {event:4} n={len(s)}  mean {s.mean():.3f} s, predicted {m.mean():.3f}   p99 {np.quantile(s, .99):.2f}, predicted {np.quantile(m, .99):.2f}   max {s.max():.2f}, predicted {m.max():.2f}   D={d:.3f} p={p:.2f}")
    for i, (p, fault, event) in enumerate(sorted(tests)):
        print(f"{fault} {event}: p={min(1, p * (len(tests) - i)):.2f} after Holm-Bonferroni for {len(tests)} tests")


def alarm_probe(rtt, p=0.01, burst=3.0):
    """Exact mean time between false downs, and how long one lasts, for the Gilbert channel (fall 3, rise 2)."""
    b = 1 / burst
    a = b * p / (1 - p)
    good, lost = INTERVAL + 2 * rtt, INTERVAL + TIMEOUT
    up = np.linalg.solve([[a, -a, 0], [-b, 1, b - 1], [-b, 0, 1]], [(1 - a) * good + a * lost] + [b * good + (1 - b) * lost] * 2)[0]
    down = np.linalg.solve([[b, -b], [-a, 1]], [b * good + (1 - b) * lost, (1 - a) * good + a * lost])[0]
    return up + down, down


def alarm_time(rtt, outage=6.0, share=0.01, ports=6000, secs=3600.0):
    """The same by simulation, for outages in time. A lost request is sent again by TCP."""
    calm, downs, lasted = outage * (1 - share) / share, 0, 0.0
    for _ in range(ports):
        k = int(secs / (calm + outage) * 3 + 30)
        ends = np.cumsum(np.stack([rng.exponential(calm, k), rng.exponential(outage, k)], 1).ravel())
        out = lambda t: np.searchsorted(ends, t, "right") & 1
        t, up, fails, oks, since = rng.uniform(0, INTERVAL), True, 0, 0, 0.0
        while t < secs:
            j = np.searchsorted(ends, t, "right")
            if up and fails == 0 and not j & 1 and ends[j] - t > 50:
                t = ends[j] - rng.uniform(20, 30)  # nothing happens in a calm period
                continue
            ok, took = True, 2 * rtt
            if out(t + rtt / 2):
                ok, took = False, TIMEOUT
            elif out(t + 1.5 * rtt):
                ok, took, wait = False, TIMEOUT, rtt + max(0.2, 2 * rtt)
                again = t + rtt + wait
                while again + rtt < t + TIMEOUT:
                    if not out(again + rtt / 2):
                        ok, took = True, again + rtt - t
                        break
                    wait *= 2
                    again += wait
            t += took
            fails, oks = (0, oks + 1) if ok else (fails + 1, 0)
            if up and fails >= FALL:
                up, downs, since = False, downs + 1, t
            elif not up and oks >= RISE:
                up, lasted = True, lasted + t - since
            t += rng.uniform(0.9 * INTERVAL, 1.1 * INTERVAL)
    return ports * secs / downs, lasted / downs


def alarms(a):
    first, last = map(int, a.ports.split("-"))
    total = want = 0
    for spec in a.logs:
        rtt, log = spec.split(":", 1)
        start, downs, lasted = {}, 0, []
        for line in open(log):
            if '"health changed"' not in line:
                continue
            r = json.loads(line)
            t, port, up = int(r["Timestamp"]) / 1e9, int(r["Attributes"]["target"].rsplit(":", 1)[1]), r["Attributes"]["up"]
            if not first <= port <= last:
                continue
            if up and port in start:
                lasted.append(t - start.pop(port))
            elif not up and a.since <= t <= a.to:
                downs, start[port] = downs + 1, t
        every, stay = (alarm_probe if a.loss == "probe" else alarm_time)(float(rtt) / 1e3)
        w = (last - first + 1) * (a.to - a.since) / every
        total, want = total + downs, want + w
        print(f"{log}: {downs} false downs, predicted {w:.0f} (one in {every / 60:.1f} min for each backend)   lasted {np.mean(lasted):.2f} s, predicted {stay:.2f}")
    print(f"all: {total} of {want:.0f}, ratio {total / want:.3f} +- {1.96 * math.sqrt(total) / want:.3f}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(required=True)
    t = sub.add_parser("timing")
    t.add_argument("files", nargs="+")
    t.set_defaults(run=timing)
    f = sub.add_parser("alarms")
    f.add_argument("--ports", required=True)
    f.add_argument("--loss", choices=("probe", "time"), required=True)
    f.add_argument("--from", dest="since", type=float, required=True)
    f.add_argument("--to", type=float, required=True)
    f.add_argument("logs", nargs="+")
    f.set_defaults(run=alarms)
    a = p.parse_args()
    a.run(a)


if __name__ == "__main__":
    main()
