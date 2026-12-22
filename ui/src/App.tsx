import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Alert } from "@/components/arc/alert/alert";
import { Badge } from "@/components/arc/badge/badge";
import { Button } from "@/components/arc/button/button";
import { EmptyState } from "@/components/arc/empty-state/empty-state";
import { MetricCard } from "@/components/arc/metric-card/metric-card";
import { Pagination } from "@/components/arc/pagination/pagination";
import { SearchField } from "@/components/arc/search-field/search-field";
import SegmentedControl from "@/components/arc/segmented-control/segmented-control";
import { Skeleton } from "@/components/arc/skeleton/skeleton";
import { SortableDataTable } from "@/components/arc/sortable-data-table/sortable-data-table";
import { errorText, getReady, getStatus, type Backend, type Status } from "./api";
import { filter, overridden, paginate, views, type DomainView } from "./model";
import { OverrideDialog, overrideLabel } from "./OverrideDialog";
import { ago, clock } from "./format";
import styles from "./App.module.css";

// How often the page reads the status while it is visible.
const refreshMs = 2000;
// Backends per page: what one page costs to render, whatever the total.
const rowBudget = 200;

type Load = { status: Status | null; ready: boolean | null; error: string | null; updated: Date | null };

// useStatus reads the status and readiness every refreshMs while the page is
// visible, one request at a time. A response older than one already shown
// is dropped, so the refresh after a change is never undone by a slow poll.
function useStatus() {
  const [load, setLoad] = useState<Load>({ status: null, ready: null, error: null, updated: null });
  const sent = useRef(0);
  const shown = useRef(0);
  const refresh = useCallback(async () => {
    const n = ++sent.current;
    try {
      const [status, ready] = await Promise.all([getStatus(), getReady()]);
      if (n < shown.current) return;
      shown.current = n;
      setLoad({ status, ready, error: null, updated: new Date() });
    } catch (err) {
      if (n < shown.current) return;
      shown.current = n;
      setLoad(prev => ({ ...prev, error: errorText(err) }));
    }
  }, []);
  useEffect(() => {
    let busy = false;
    const tick = () => {
      if (busy || document.hidden) return;
      busy = true;
      refresh().finally(() => { busy = false; });
    };
    tick();
    const timer = window.setInterval(tick, refreshMs);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [refresh]);
  return { ...load, refresh };
}

type Row = {
  addr: string;
  region: string;
  priority: number;
  weight: number;
  check: string;
  dns: string;
  override: string;
  edit: string;
  backend: Backend;
};

function checkLabel(b: Backend): { label: string; tone: "success" | "danger" | "neutral" } {
  if (!b.checked) return { label: "Not checked", tone: "neutral" };
  if (!b.health?.checked) return { label: "Pending", tone: "neutral" };
  return b.local_up ? { label: "Up", tone: "success" } : { label: "Down", tone: "danger" };
}

function rotationBadge(v: DomainView) {
  if (v.total === 0) return <Badge tone="neutral">No backends</Badge>;
  if (v.inRotation === v.total) return <Badge tone="success" dot>{v.total === 1 ? "In rotation" : `All ${v.total} in rotation`}</Badge>;
  if (v.inRotation === 0) return <Badge tone="danger" dot>None in rotation</Badge>;
  return <Badge tone="warning" dot>{`${v.inRotation} of ${v.total} in rotation`}</Badge>;
}

type TableProps = { view: DomainView; onEdit: (addr: string) => void };

// DomainTable re-renders only when what it shows changes (view.sig): a
// refresh costs DOM work for the domains that changed, not for all of them.
const DomainTable = memo(function DomainTable({ view, onEdit }: TableProps) {
  const domain = view.domain;
  const rows: Row[] = domain.backends.map(b => ({
    addr: b.addr,
    region: b.region ?? "Any",
    priority: b.priority,
    weight: b.weight,
    check: checkLabel(b).label,
    dns: b.up ? "In rotation" : "Out of rotation",
    override: overrideLabel(b),
    edit: "",
    backend: b,
  }));
  const headingId = `domain-${domain.name}`;
  const facts = [`TTL ${domain.ttl} s`, domain.max_answers === 1 ? "1 answer" : `up to ${domain.max_answers} answers`];
  if (domain.affinity) facts.push("affinity");
  if (domain.fail_open) facts.push("fail-open");
  return (
    <section className={styles.card} aria-labelledby={headingId}>
      <div className={styles.cardHeader}>
        <div className={styles.domainTitle}>
          <h2 id={headingId} className={styles.domain}>{domain.name}</h2>
          {rotationBadge(view)}
        </div>
        <p className={styles.meta}>{facts.join(", ")}</p>
      </div>
      <div className={styles.tableScroll}>
        <SortableDataTable<Row>
          rows={rows}
          rowKey="addr"
          caption={`Backends of ${domain.name}`}
          itemName={{ one: "backend", other: "backends" }}
          emptyMessage="This domain lists no backends."
          defaultSort={{ key: "priority", direction: "asc" }}
          columns={[
            { key: "addr", label: "Address", render: v => <span className={styles.addr}>{String(v)}</span> },
            { key: "region", label: "Region" },
            { key: "priority", label: "Priority", numeric: true },
            { key: "weight", label: "Weight", numeric: true },
            { key: "check", label: "Health check", render: (_, row) => {
              const c = checkLabel(row.backend);
              return <Badge tone={c.tone} dot>{c.label}</Badge>;
            } },
            { key: "dns", label: "DNS", render: (_, row) => (
              <Badge tone={row.backend.up ? "success" : "danger"} dot>{row.dns}</Badge>
            ) },
            { key: "override", label: "Override", render: (v, row) => (
              overridden(row.backend)
                ? <Badge tone="warning">{String(v)}</Badge>
                : <span className={styles.muted}>{String(v)}</span>
            ) },
            { key: "edit", label: "Change", sortable: false, render: (_, row) => (
              <Button variant="ghost" size="sm" aria-label={`Edit the override of ${row.addr}`} onClick={() => onEdit(row.addr)}>Edit</Button>
            ) },
          ]}
        />
      </div>
    </section>
  );
}, (a, b) => a.view.sig === b.view.sig && a.onEdit === b.onEdit);

type Show = "all" | "attention";

export function App() {
  const { status, ready, error, updated, refresh } = useStatus();
  const [query, setQuery] = useState("");
  const [show, setShow] = useState<Show>("all");
  const [page, setPage] = useState(1);
  const [editing, setEditing] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const edit = useCallback((addr: string) => { setEditing(addr); setOpen(true); }, []);

  // O(backends) per refresh, in plain JavaScript.
  const derived = useMemo(() => (status ? views(status) : null), [status]);
  const shown = useMemo(() => (derived ? filter(derived.views, query, show === "attention") : []), [derived, query, show]);
  const pages = useMemo(() => paginate(shown, rowBudget), [shown]);
  const current = Math.min(page, Math.max(pages.length, 1));
  const listing = useMemo(() => (editing && status
    ? status.domains.flatMap(d => d.backends.filter(b => b.addr === editing).map(b => ({ domain: d.name, backend: b })))
    : []), [editing, status]);

  // A new search or view starts from the first page.
  const changeQuery = (q: string) => { setQuery(q); setPage(1); };
  const changeShow = (v: string) => { setShow(v as Show); setPage(1); };

  const summary = derived?.summary;
  return (
    <main className={styles.page}>
      <header className={styles.header}>
        <div className={styles.heading}>
          <h1 className={styles.title}>gslbd</h1>
          <p className={styles.meta}>
            {status
              ? `Generation ${status.generation}, loaded ${clock(status.loaded_at)}. Process ${status.pid}. Updated ${clock(updated)}.`
              : "Reading the status"}
          </p>
        </div>
        {ready !== null && <Badge tone={ready ? "success" : "warning"} dot>{ready ? "Ready" : "Not ready"}</Badge>}
      </header>

      {error && (
        <Alert tone={status ? "warning" : "danger"} title={status && updated ? `Showing the status from ${ago(updated.toISOString())} ago` : "The status could not load"}>
          <p className={styles.alertText}>{error}</p>
          <Button variant="secondary" size="sm" onClick={refresh}>Try again</Button>
        </Alert>
      )}

      {/* Read out when the counts change, not on every refresh. */}
      <p className={styles.srOnly} aria-live="polite">
        {summary ? `${summary.inRotation} of ${summary.backends} backends in rotation. ${summary.attention} domains need attention.` : ""}
      </p>

      <section className={styles.kpis} aria-label="Summary" aria-busy={!summary}>
        {summary ? (
          <>
            <MetricCard label="Domains" value={summary.domains} context={`${summary.attention} need attention`} />
            <MetricCard label="In rotation" value={summary.inRotation} context={`Of ${summary.backends} backends`} />
            <MetricCard label="Out of rotation" value={summary.backends - summary.inRotation} context="Down, drained or weight 0" />
            <MetricCard label="Overrides" value={summary.overrides} context="Addresses an operator set" />
          </>
        ) : [0, 1, 2, 3].map(i => <Skeleton key={i} lines={2} className={styles.kpiSkeleton} />)}
      </section>

      {status && status.domains.length > 0 && (
        <div className={styles.toolbar}>
          <div className={styles.search}>
            <SearchField label="Find a domain or address" placeholder="app.example.com or 192.0.2.10" value={query} onValueChange={changeQuery} />
          </div>
          <SegmentedControl
            label="Domains to show"
            value={show}
            onValueChange={changeShow}
            options={[
              { value: "all", label: `All ${summary?.domains ?? 0}` },
              { value: "attention", label: `Needs attention ${summary?.attention ?? 0}` },
            ]}
          />
        </div>
      )}

      {!status ? (
        <section className={styles.card} aria-busy="true"><Skeleton lines={5} /></section>
      ) : status.domains.length === 0 ? (
        <section className={styles.card}>
          <EmptyState title="No domains" description="The loaded configuration lists no domains. Add one and reload gslbd with SIGHUP." />
        </section>
      ) : shown.length === 0 ? (
        <section className={styles.card}>
          {show === "attention" && query === ""
            ? <EmptyState title="Nothing needs attention" description="Every backend is in rotation, every probe passes and no override is set." action={<Button variant="secondary" onClick={() => changeShow("all")}>Show all domains</Button>} />
            : <EmptyState title="No domain matches" description="Search looks in domain names and backend addresses." action={<Button variant="secondary" onClick={() => { changeQuery(""); changeShow("all"); }}>Clear the search</Button>} />}
        </section>
      ) : (
        <>
          {pages[current - 1].map(v => <DomainTable key={v.domain.name} view={v} onEdit={edit} />)}
          {pages.length > 1 && (
            <div className={styles.pager}>
              <p className={styles.meta}>{`Page ${current} of ${pages.length}, ${shown.length} domains`}</p>
              <Pagination page={current} pageCount={pages.length} onPageChange={p => { setPage(p); window.scrollTo({ top: 0 }); }} label="Pages of domains" />
            </div>
          )}
        </>
      )}

      <OverrideDialog open={open} addr={editing} listing={listing} onOpenChange={setOpen} onApplied={refresh} />

      <footer className={styles.footer}>
        <a href="/licenses.txt">Third-party licenses</a>
      </footer>
    </main>
  );
}
