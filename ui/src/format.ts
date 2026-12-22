// Times are shown in the browser's time zone, 24-hour, with a fixed locale.
const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

export function clock(t: string | Date | null): string {
  if (t === null) return "";
  const d = typeof t === "string" ? new Date(t) : t;
  return Number.isNaN(d.getTime()) ? "" : time.format(d);
}

// ago says how long ago t was, in the largest whole unit.
export function ago(t: string, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - new Date(t).getTime()) / 1000));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h`;
  return `${Math.floor(s / 86400)} d`;
}

export function millis(ns: number): string {
  const ms = ns / 1e6;
  return ms < 10 ? `${ms.toFixed(1)} ms` : `${Math.round(ms)} ms`;
}
