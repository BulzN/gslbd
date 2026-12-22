// node --test src/model.test.ts (Node strips the types; no test framework).
import assert from "node:assert/strict";
import { test } from "node:test";
import type { Backend, Domain, Status } from "./api.ts";
import { filter, paginate, views } from "./model.ts";

function backend(addr: string, over: Partial<Backend> = {}): Backend {
  return { addr, weight: 1, priority: 0, checked: false, up: true, local_up: true, weight_percent: 100, ...over };
}

function domain(name: string, backends: Backend[]): Domain {
  return { name, ttl: 30, max_answers: 1, fail_open: true, affinity: false, backends };
}

function status(domains: Domain[]): Status {
  return { pid: 1, generation: 1, loaded_at: "2026-01-01T00:00:00Z", domains };
}

test("summary counts backends, rotation, distinct overridden addresses and domains needing attention", () => {
  const { views: vs, summary } = views(status([
    domain("a.test", [backend("10.0.0.1"), backend("10.0.0.2", { up: false, pin: "drain" })]),
    domain("b.test", [backend("10.0.0.2", { pin: "drain", up: false }), backend("10.0.0.3", { weight_percent: 50 })]),
    domain("c.test", [backend("10.0.0.4")]),
    domain("d.test", [backend("10.0.0.5", { checked: true, local_up: false, health: { up: false, checked: true, last_check: "", latency_ns: 0, since: "" } })]),
  ]));
  assert.deepEqual(summary, { domains: 4, backends: 6, inRotation: 4, overrides: 2, attention: 3 });
  assert.deepEqual(vs.map(v => v.attention), [true, true, false, true]);
  assert.deepEqual(vs.map(v => [v.inRotation, v.total]), [[1, 2], [1, 2], [1, 1], [1, 1]]);
});

test("a probe that has not answered yet is not a failure", () => {
  const { views: vs } = views(status([
    domain("a.test", [backend("10.0.0.1", { checked: true, local_up: false, health: { up: false, checked: false, last_check: "", latency_ns: 0, since: "" } })]),
  ]));
  assert.equal(vs[0].attention, false);
});

test("the signature changes with what the table shows, and only then", () => {
  const sig = (b: Backend) => views(status([domain("a.test", [b])])).views[0].sig;
  const base = sig(backend("10.0.0.1"));
  assert.equal(sig(backend("10.0.0.1")), base);
  for (const changed of [{ up: false }, { pin: "down" as const }, { weight_percent: 10 }, { region: "eu" }, { priority: 1 }, { weight: 2 }]) {
    assert.notEqual(sig(backend("10.0.0.1", changed)), base, JSON.stringify(changed));
  }
  // Probe latency and timestamps are not in the table.
  const h = { up: true, checked: true, last_check: "x", latency_ns: 1, since: "y" };
  assert.equal(sig(backend("10.0.0.1", { checked: true, health: h })), sig(backend("10.0.0.1", { checked: true, health: { ...h, last_check: "z", latency_ns: 9 } })));
});

test("filter matches the domain name or an address, case ignored, and the attention flag", () => {
  const { views: vs } = views(status([
    domain("App.test", [backend("10.0.0.1")]),
    domain("db.test", [backend("2001:DB8::1", { up: false })]),
  ]));
  assert.deepEqual(filter(vs, " app ", false).map(v => v.domain.name), ["App.test"]);
  assert.deepEqual(filter(vs, "2001:db8", false).map(v => v.domain.name), ["db.test"]);
  assert.deepEqual(filter(vs, "", true).map(v => v.domain.name), ["db.test"]);
  assert.deepEqual(filter(vs, "app", true), []);
  assert.equal(filter(vs, "", false).length, 2);
});

test("pages hold about rowBudget backends, never split a domain, never come out empty", () => {
  const { views: vs } = views(status([
    domain("a", [backend("1"), backend("2")]),
    domain("b", [backend("3"), backend("4"), backend("5")]),
    domain("c", Array.from({ length: 9 }, (_, i) => backend(`c${i}`))),
    domain("d", [backend("6")]),
  ]));
  const names = (pages: ReturnType<typeof paginate>) => pages.map(p => p.map(v => v.domain.name).join(""));
  assert.deepEqual(names(paginate(vs, 5)), ["ab", "c", "d"]);
  assert.deepEqual(names(paginate(vs, 100)), ["abcd"]);
  assert.deepEqual(names(paginate(vs, 1)), ["a", "b", "c", "d"]);
  assert.deepEqual(paginate([], 5), []);
});

test("10,000 backends are summarised, filtered and paged in well under a refresh", () => {
  const ds = Array.from({ length: 2000 }, (_, d) => domain(`d${d}.test`,
    Array.from({ length: 5 }, (_, i) => backend(`10.${d >> 8}.${d & 255}.${i}`, { up: (d + i) % 7 !== 0 }))));
  const start = performance.now();
  const { views: vs, summary } = views(status(ds));
  const pages = paginate(filter(vs, "10.3.", false), 200);
  const ms = performance.now() - start;
  assert.equal(summary.backends, 10000);
  assert.ok(pages.length > 0);
  assert.ok(ms < 250, `took ${ms.toFixed(1)} ms`);
});
