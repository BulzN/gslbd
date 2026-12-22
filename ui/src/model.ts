// What the page derives from one status document, kept free of React so it
// can be tested with node --test. Every function here is linear in what it
// is given; the page renders one page of domains, so its cost per refresh
// is O(backends) in plain JavaScript and O(page) in the DOM.
import type { Backend, Domain, Status } from "./api";

export type DomainView = {
  domain: Domain;
  total: number;
  inRotation: number;
  // A backend is out of rotation, fails its own probe, or has an override.
  attention: boolean;
  // Lower-case domain name and backend addresses, for search.
  haystack: string;
  // Everything the domain's table shows. Equal signatures, equal tables, so
  // a refresh re-renders only the domains that changed.
  sig: string;
};

export type Summary = {
  domains: number;
  backends: number;
  inRotation: number;
  overrides: number; // distinct addresses
  attention: number; // domains
};

export function overridden(b: Backend): boolean {
  return b.pin !== undefined || b.weight_percent !== 100;
}

export function probeDown(b: Backend): boolean {
  return b.checked && b.health?.checked === true && !b.local_up;
}

export function views(s: Status): { views: DomainView[]; summary: Summary } {
  const out: DomainView[] = [];
  const overrides = new Set<string>();
  let backends = 0;
  let inRotation = 0;
  let attention = 0;
  for (const d of s.domains) {
    let up = 0;
    let flagged = false;
    const parts: string[] = [d.name, String(d.ttl), String(d.max_answers), String(d.affinity), String(d.fail_open)];
    const addrs: string[] = [d.name.toLowerCase()];
    for (const b of d.backends) {
      if (b.up) up++;
      if (overridden(b)) overrides.add(b.addr);
      if (!b.up || probeDown(b) || overridden(b)) flagged = true;
      addrs.push(b.addr.toLowerCase());
      parts.push(b.addr, b.region ?? "", String(b.priority), String(b.weight), String(b.checked),
        String(b.health?.checked ?? false), String(b.local_up), String(b.up), b.pin ?? "", String(b.weight_percent));
    }
    backends += d.backends.length;
    inRotation += up;
    if (flagged) attention++;
    out.push({ domain: d, total: d.backends.length, inRotation: up, attention: flagged, haystack: addrs.join(" "), sig: parts.join("|") });
  }
  return { views: out, summary: { domains: s.domains.length, backends, inRotation, overrides: overrides.size, attention } };
}

// filter keeps the domains whose name or a backend address contains query
// (case ignored), and with onlyAttention, those that need attention.
export function filter(vs: DomainView[], query: string, onlyAttention: boolean): DomainView[] {
  const q = query.trim().toLowerCase();
  return vs.filter(v => (!onlyAttention || v.attention) && (q === "" || v.haystack.includes(q)));
}

// paginate splits domains into pages of about rowBudget backends, so a page
// costs the same to render however many domains there are. A domain is
// never split, and a page holds at least one.
export function paginate(vs: DomainView[], rowBudget: number): DomainView[][] {
  const pages: DomainView[][] = [];
  let page: DomainView[] = [];
  let rows = 0;
  for (const v of vs) {
    if (page.length > 0 && rows + v.total > rowBudget) {
      pages.push(page);
      page = [];
      rows = 0;
    }
    page.push(v);
    rows += v.total;
  }
  if (page.length > 0) pages.push(page);
  return pages;
}
