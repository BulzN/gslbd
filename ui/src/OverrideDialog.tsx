import { useState, type FormEvent } from "react";
import { Alert } from "@/components/arc/alert/alert";
import { Button } from "@/components/arc/button/button";
import { Dialog, DialogClose, DialogContent } from "@/components/arc/dialog/dialog";
import { NumberField } from "@/components/arc/number-field/number-field";
import { RadioGroup } from "@/components/arc/radio-group/radio-group";
import { errorText, maxWeightPercent, putOverride, type Backend, type PinState } from "./api";
import { ago, millis } from "./format";
import styles from "./OverrideDialog.module.css";

const states: { value: PinState; label: string; description: string }[] = [
  { value: "auto", label: "Auto", description: "Follow the health check." },
  { value: "up", label: "Force up", description: "Answer it even when the check fails." },
  { value: "drain", label: "Drain", description: "Never answer it, not even when every backend is down." },
  { value: "down", label: "Force down", description: "Treat it as down. With fail-open it is still answered when every backend is down." },
];

const stateNames: Record<PinState, string> = { auto: "None", up: "Force up", drain: "Drain", down: "Force down" };

// overrideLabel names what an operator set on a backend's address.
export function overrideLabel(b: Backend): string {
  const state = stateNames[b.pin ?? "auto"];
  if (b.weight_percent === 100) return state;
  return b.pin ? `${state}, weight ${b.weight_percent}%` : `Weight ${b.weight_percent}%`;
}

function healthLine(b: Backend): string {
  const h = b.health;
  if (!b.checked || !h) return "No health check";
  if (!h.checked) return "Waiting for the first probe";
  if (h.up) return `Up for ${ago(h.since)}, ${millis(h.latency_ns)}`;
  return `Down for ${ago(h.since)}: ${h.error ?? "no reason given"}`;
}

type Listing = { domain: string; backend: Backend }[];

// The dialog names at most this many domains: an address listed in hundreds
// of them keeps a dialog of the same size.
const shownDomains = 4;

function domainList(listing: Listing): string {
  const names = listing.slice(0, shownDomains).map(l => l.domain);
  const more = listing.length - names.length;
  return more > 0 ? `${names.join(", ")} and ${more} more` : names.join(", ");
}

type Props = {
  open: boolean;
  addr: string | null;
  // Every domain that lists addr, with its backend there.
  listing: Listing;
  onOpenChange: (open: boolean) => void;
  onApplied: () => Promise<void>;
};

// OverrideDialog sets the state and weight of one address, in every domain
// that lists it (PUT /api/v1/pins/<address>).
export function OverrideDialog({ open, addr, listing, onOpenChange, onApplied }: Props) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {addr && (
        <DialogContent title={`Override ${addr}`} description={listing.length > 0 ? `Applies in every domain that lists it: ${domainList(listing)}.` : "No domain lists this address any more."}>
          {/* Keyed by address: each opening starts from what is in place now. */}
          <OverrideForm key={addr} addr={addr} listing={listing} onDone={async () => { await onApplied(); onOpenChange(false); }} />
        </DialogContent>
      )}
    </Dialog>
  );
}

function OverrideForm({ addr, listing, onDone }: { addr: string; listing: Listing; onDone: () => Promise<void> }) {
  // What was in place when the dialog opened. Only the fields the operator
  // changes from it are sent, so a change someone else makes meanwhile to
  // the other field stays.
  const [initial] = useState(() => ({ state: listing[0]?.backend.pin ?? "auto", weight: listing[0]?.backend.weight_percent ?? 100 }));
  const [state, setState] = useState<PinState>(initial.state);
  const [weight, setWeight] = useState(initial.weight);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const changes = {
    ...(state !== initial.state && { state }),
    ...(weight !== initial.weight && { weight }),
  };
  const changed = Object.keys(changes).length > 0;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!changed || saving) return;
    setSaving(true);
    setError(null);
    try {
      await putOverride(addr, changes);
      await onDone();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form className={styles.form} onSubmit={submit}>
      <dl className={styles.health}>
        {listing.slice(0, shownDomains).map(({ domain, backend }) => (
          <div key={domain} className={styles.healthRow}>
            <dt>{domain}</dt>
            <dd>{healthLine(backend)}</dd>
          </div>
        ))}
      </dl>
      <RadioGroup label="State" name="state" value={state} onValueChange={v => setState(v as PinState)} options={states} />
      <NumberField
        label="Weight"
        value={weight}
        onValueChange={setWeight}
        min={0}
        max={maxWeightPercent}
        step={10}
        suffix="%"
        description="Percent of the weight each domain configures. 0 takes it out of rotation."
      />
      {error && <Alert tone="danger" title="The override was not applied">{error}</Alert>}
      <div className={styles.actions}>
        <DialogClose asChild><Button type="button" variant="secondary">Cancel</Button></DialogClose>
        <Button type="submit" loading={saving} disabled={!changed || listing.length === 0}>Apply override</Button>
      </div>
    </form>
  );
}
