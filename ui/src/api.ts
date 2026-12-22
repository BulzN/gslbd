// The admin API the page reads and writes: GET /api/v1/status, GET /readyz
// and PUT /api/v1/pins/<address>. Same origin, so the server's write checks
// (loopback, Host, cross-origin) apply to this page as to curl.

export type Health = {
  up: boolean;
  checked: boolean;
  last_check: string;
  latency_ns: number;
  error?: string;
  since: string;
};

export type Backend = {
  addr: string;
  weight: number;
  priority: number;
  region?: string;
  checked: boolean;
  up: boolean;
  local_up: boolean;
  pin?: PinState;
  weight_percent: number;
  health?: Health;
};

export type Domain = {
  name: string;
  ttl: number;
  max_answers: number;
  fail_open: boolean;
  affinity: boolean;
  backends: Backend[];
};

export type Status = {
  pid: number;
  generation: number;
  loaded_at: string;
  domains: Domain[];
};

export type PinState = "auto" | "up" | "drain" | "down";

export type Override = { state: PinState; weight: number };

// A read that takes longer is abandoned and reported, instead of leaving the
// page waiting on a server that may be gone.
const readTimeoutMs = 5000;
const writeTimeoutMs = 10000;

// The server's limit on a weight override, in percent (state.MaxWeightPercent).
export const maxWeightPercent = 1000;

// errorText says what went wrong in words an operator can act on.
export function errorText(err: unknown): string {
  if (err instanceof DOMException && err.name === "TimeoutError") return "gslbd did not answer in time. It may be overloaded or stopped.";
  if (err instanceof TypeError) return "gslbd cannot be reached. Check that it runs and that this address reaches its admin listener.";
  return err instanceof Error ? err.message : String(err);
}

async function failure(res: Response): Promise<Error> {
  const text = (await res.text()).trim();
  return new Error(text || `${res.status} ${res.statusText}`);
}

export async function getStatus(): Promise<Status> {
  const res = await fetch("/api/v1/status", { signal: AbortSignal.timeout(readTimeoutMs), cache: "no-store" });
  if (!res.ok) throw await failure(res);
  return res.json();
}

export async function getReady(): Promise<boolean> {
  const res = await fetch("/readyz", { signal: AbortSignal.timeout(readTimeoutMs), cache: "no-store" });
  return res.ok;
}

// putOverride sends only the fields given: the server keeps the others, so
// two operators changing different fields of one address do not undo each
// other.
export async function putOverride(addr: string, o: Partial<Override>): Promise<void> {
  const args = new URLSearchParams();
  if (o.state !== undefined) args.set("state", o.state);
  if (o.weight !== undefined) args.set("weight", String(o.weight));
  const res = await fetch(`/api/v1/pins/${encodeURIComponent(addr)}?${args}`, { method: "PUT", signal: AbortSignal.timeout(writeTimeoutMs) });
  if (!res.ok) throw await failure(res);
}
