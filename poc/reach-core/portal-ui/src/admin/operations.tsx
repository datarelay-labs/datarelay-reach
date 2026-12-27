import { useMemo, useState } from "react";
import { Button, type AlertPolicyState, type OperationalAlertsAdapter, type OperationalAlertsProps, type ReadBack } from "@datarelay-labs/foundation";
import { read, write } from "./api";
import { Check, Choice, Field, Panel, save, submitted, Text, Told, useArea, useWork } from "./parts";

type Alerts = ReadBack<AlertPolicyState> & { revision: string };

const NAMES: Record<string, string> = {
  disk_low: "Little free space",
  address_down: "The public address does not answer",
  certificate_expiring: "The certificate ends soon",
  product_record_filling: "The record of product changes fills up",
  backup_overdue: "No backup for 30 days",
};

/** The shared list of rules, tests and deliveries. What is set is changed in `AlertSettings`, after the password. */
export function useAlerts(on: boolean, turn: number): OperationalAlertsProps | undefined {
  return useMemo(() => {
    if (!on) return undefined;
    const no = () => Promise.reject(new Error("Not offered here"));
    const adapter: OperationalAlertsAdapter = { read: () => read<Alerts>("alerts"), preview: no, configure: no, test: (request) => write("alerts/test", request) };
    return { adapter, canRead: true, canTest: true };
  }, [on, turn]);
}

export function AlertSettings({ changed }: { changed: () => void }) {
  const { state, error, load } = useArea<Alerts>("alerts");
  return (
    <Panel title="Alert settings" intro="Reach looks at this server every minute and sends a message to one webhook, such as an incoming webhook of a chat or an on-call service.">
      {error && <p role="alert">{error}</p>}
      {state && <Settings key={state.revision} now={state} changed={async () => { await load(); changed(); }} />}
    </Panel>
  );
}

function Settings({ now, changed }: { now: Alerts; changed: () => Promise<void> }) {
  const { effective, revision } = now;
  const { busy, said, work } = useWork();
  const [monitor, setMonitor] = useState(effective.monitorEnabled);
  const [pause, setPause] = useState(String(effective.cooldownSeconds));
  const [rules, setRules] = useState(effective.rules.map(({ id, enabled, severity }) => ({ id, enabled, severity })));
  const [address, setAddress] = useState(""), [none, setNone] = useState(false);
  const channel = effective.channels.find((c) => c.kind === "webhook");
  const rule = (id: string, change: Partial<(typeof rules)[number]>) => setRules(rules.map((r) => (r.id === id ? { ...r, ...change } : r)));
  const keep = () => work(async () => {
    const seconds = Number(pause);
    if (!Number.isInteger(seconds) || seconds < 10 || seconds > 86400) throw new Error("The pause between two messages is 10 to 86400 seconds.");
    await write("alerts/save", { expectedRevision: revision, monitorEnabled: monitor, cooldownSeconds: seconds, rules, ...(none ? { webhook: null } : address.trim() ? { webhook: address.trim() } : {}) });
    setAddress("");
    await changed();
  });
  return (
    <form className="reach-stack" onSubmit={submitted(() => void keep())}>
      <Told said={said} />
      <p>{channel?.configured ? `${channel.label}. Its full address is not shown again.` : "There is no webhook yet, so nothing is sent."}</p>
      <Field label={channel?.configured ? "New webhook address" : "Webhook address"} hint={channel?.configured ? "Leave it empty to keep the one there is." : "Starts with https:// or http://"}>
        {(id, described) => <input id={id} aria-describedby={described} className="dr-input" type="password" autoComplete="off" maxLength={2048} value={address} disabled={busy || none} onChange={(e) => setAddress(e.target.value)} />}
      </Field>
      {channel?.configured && <Check label="Remove the webhook" on={none} set={setNone} disabled={busy} />}
      <Check label="Watch this server" on={monitor} set={setMonitor} disabled={busy} />
      <Text label="Seconds between two messages of the same kind" inputMode="numeric" maxLength={5} value={pause} set={setPause} disabled={busy} required />
      {rules.map((r) => (
        <fieldset key={r.id} className="reach-field reach-stack" disabled={busy}>
          <legend>{NAMES[r.id] ?? r.id}</legend>
          <Check label="Send a message" on={r.enabled} set={(enabled) => rule(r.id, { enabled })} />
          <Choice label="Severity" value={r.severity} set={(severity) => rule(r.id, { severity: severity === "CRITICAL" ? "CRITICAL" : "WARNING" })} options={[["WARNING", "Warning"], ["CRITICAL", "Critical"]]} />
        </fieldset>
      ))}
      <div><Button type="submit" disabled={busy}>Save alert settings</Button></div>
    </form>
  );
}

export function SupportBundle() {
  const { busy, said, work } = useWork();
  const make = () => work(async () => {
    const made = await write<{ name: string; data: string; files: string[] }>("support/make", {});
    save(made.name, made.data);
    return { tone: "success", text: `${made.name} was downloaded. It holds ${made.files.join(", ")} and a manifest.` };
  });
  return (
    <Panel title="Support bundle" intro="A ZIP file for somebody who helps with this server: health, address, certificate dates, retention, the names, roles and teams of the accounts, and the last 100 audit entries.">
      <Told said={said} />
      <p>No password, key, token or webhook address is in it, and no registered application, target sign-in or content of Work. It does name people and this address, so give it only to who may see that.</p>
      <div><Button variant="secondary" disabled={busy} onClick={() => void make()}>Make support bundle</Button></div>
    </Panel>
  );
}
