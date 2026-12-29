import { useEffect, useRef, useState, type ReactNode } from "react";
import { Alert, Button, StatusBadge } from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Check, Choice, Facts, Panel, submitted, Sure, Text, Told, useArea, useWork, type Said } from "./parts";
import { clock } from "./time";

type Http = "redirect" | "off" | "trusted_proxy";
type Settings = {
  host: string; httpsPort: number; httpPort: number; http: Http; trustedProxies: string[]; publicPort: number | null; certificate: string;
};
type Certificate = {
  id: string; source: string; names: string[]; issuer: string; notBefore: string; notAfter: string;
  daysLeft: number; expired: boolean; trusted: boolean; fingerprint: string; renewable: boolean;
};
type Edge = {
  revision: string; active: Settings; desired: Settings; origin: string; desiredOrigin: string; pendingApply: boolean;
  trial: null | { phase: "applying" | "waiting"; origin: string; previousOrigin: string; secondsLeft: number; actor: string };
  trialSeconds: number;
  standing?: string;
  returning?: null | { gone: string; reason: string; tries: number; problem: string | null };
  last: null | { outcome: string; reason: string; origin: string; time: number };
  former: string[]; certificate: Certificate | null; certificates: Certificate[]; canIssue: boolean;
  job: null | { kind: string; state: "running" | "done" | "failed"; message: string };
  working: boolean; listeners: { http: boolean; https: boolean };
  open: { browsers: { signed_in: number; with_person: number }; desktops: number };
};
type Look = { allowed: boolean; blockers: string[]; warnings: string[]; origin: string; currentOrigin: string; moves: boolean; trialSeconds: number };

const HTTP: [Http, string][] = [
  ["redirect", "Send browsers on to the HTTPS address"],
  ["off", "Nothing listens for plain HTTP"],
  ["trusted_proxy", "Accept plain HTTP from my own proxy only"],
];
const SOURCES: Record<string, string> = { lets_encrypt: "Let's Encrypt", imported: "Imported", self_signed: "Made on this server", existing: "From the installation" };
const HERE = "/native-login/member/portal/administration/";

/** The certificate states its end the way OpenSSL writes it. */
const day = (at: string) => { const time = new Date(at); return Number.isNaN(time.getTime()) ? at : time.toISOString().slice(0, 10); };

/** What the edge serves and wants, asked again while something is under way. */
function useEdge() {
  const area = useArea<Edge>("network");
  // The last state that was read stays while the server moves, marked as not current.
  const [known, setKnown] = useState<Edge | null>(null);
  useEffect(() => { if (area.state) setKnown(area.state); }, [area.state]);
  const [moving, setMoving] = useState(false);
  const busy = moving || Boolean(known?.trial) || known?.job?.state === "running";
  const { load } = area;
  useEffect(() => {
    if (!busy) return;
    const timer = setInterval(() => void load(), 2500);
    return () => clearInterval(timer);
  }, [busy, load]);
  useEffect(() => { if (area.state && !area.state.trial) setMoving(false); }, [area.state]);
  return { ...area, known, moving, setMoving };
}

/** The change that waits for a person, on every administration page, because it ends by itself. */
export function Trial({ edge, changed }: { edge: Edge; changed: () => void }) {
  const { busy, said, work } = useWork();
  const trial = edge.trial;
  const [left, setLeft] = useState(trial?.secondsLeft ?? 0);
  useEffect(() => {
    setLeft(trial?.secondsLeft ?? 0);
    const timer = setInterval(() => setLeft((n) => Math.max(0, n - 1)), 1000);
    return () => clearInterval(timer);
  }, [trial?.secondsLeft]);
  if (!trial) return <Told said={said} />;
  const arrived = location.origin === trial.origin;
  return (
    <Alert tone="warning" title="A new address is on trial">
      <div className="reach-stack">
        {trial.phase === "applying" ? <p>Reach is being put at {trial.origin}.</p> : (
          <p>
            {arrived ? `You opened ${trial.origin}, so it works for you. Keep it?` : `Open ${trial.origin}, sign in there and confirm it.`}{" "}
            Without that, {trial.previousOrigin} comes back in {left} seconds.
          </p>
        )}
        {trial.phase === "waiting" && (
          <div className="reach-actions">
            {arrived
              ? <Button disabled={busy} onClick={() => void work(async () => { await write("network/confirm", {}); changed(); return { tone: "success", text: `${trial.origin} is kept.` }; })}>Keep this address</Button>
              : <a href={trial.origin + HERE + "network"}>Open the new address</a>}
            <Button variant="secondary" disabled={busy} onClick={() => void work(async () => { await write("network/restore", {}); return { tone: "info", text: `${trial.previousOrigin} comes back in a few seconds.` }; })}>Go back now</Button>
          </div>
        )}
        <Told said={said} />
      </div>
    </Alert>
  );
}

/** The same notice for pages that do not show the address themselves. */
export function TrialNotice() {
  const { known, load } = useEdge();
  return known?.trial ? <Trial edge={known} changed={() => void load()} /> : null;
}

type Draft = Omit<Settings, "httpsPort" | "httpPort" | "publicPort" | "trustedProxies"> & { httpsPort: string; httpPort: string; publicPort: string; trustedProxies: string };
const drafted = (s: Settings): Draft => ({
  ...s, httpsPort: String(s.httpsPort), httpPort: String(s.httpPort), publicPort: s.publicPort === null || s.publicPort === undefined ? "" : String(s.publicPort),
  trustedProxies: (s.trustedProxies ?? []).join("\n"),
});
const port = (text: string) => (/^\d{1,5}$/.test(text.trim()) && Number(text) >= 1 && Number(text) <= 65535 ? Number(text) : null);

/** The settings as the server takes them, or what is wrong with what was typed. */
export function settled(d: Draft): Settings | string {
  const https = port(d.httpsPort), http = port(d.httpPort), shown = d.publicPort.trim() === "" ? null : port(d.publicPort);
  if (!d.host.trim()) return "Enter the name or address of the service.";
  if (https === null) return "The HTTPS port is a number from 1 to 65535.";
  if (http === null) return "The HTTP port is a number from 1 to 65535.";
  if (d.publicPort.trim() !== "" && shown === null) return "The public port is a number from 1 to 65535, or empty.";
  return {
    host: d.host.trim().toLowerCase(), httpsPort: https, httpPort: http, http: d.http, publicPort: shown, certificate: d.certificate,
    trustedProxies: d.http === "trusted_proxy" ? d.trustedProxies.split(/[\s,]+/).filter(Boolean) : [],
  };
}

function Certificates({ value, set, rows, disabled }: { value: string; set: (id: string) => void; rows: Certificate[]; disabled: boolean }) {
  const known = rows.some((c) => c.id === value);
  return (
    <Choice label="Certificate" value={known ? value : ""} set={set} disabled={disabled}
      options={[...(known ? [] : [["", "Choose a certificate"] as [string, string]]),
        ...rows.map((c): [string, string] => [c.id, `${c.names.join(", ")} · ${SOURCES[c.source] ?? c.source} · until ${day(c.notAfter)}`])]} />
  );
}

function Change({ edge, fields, moving, setMoving, load }: {
  edge: Edge; fields: "https" | "network"; moving: boolean; setMoving: (on: boolean) => void; load: () => Promise<unknown>;
}) {
  const { busy, said, setSaid, work } = useWork();
  const [draft, setDraft] = useState(() => drafted(edge.desired));
  const [look, setLook] = useState<{ of: string; result: Look } | null>(null);
  const [sure, setSure] = useState(false);
  const [goal, setGoal] = useState<{ origin: string; seconds: number } | null>(null);
  // Somebody else's change replaces what was typed, so nobody saves over it unseen.
  const base = useRef(edge.revision);
  useEffect(() => {
    if (base.current === edge.revision) return;
    base.current = edge.revision;
    setDraft(drafted(edge.desired)); setLook(null); setSure(false);
  }, [edge.revision, edge.desired]);
  useEffect(() => { if (!edge.trial && !moving) setGoal(null); }, [edge.trial, moving]);

  const locked = busy || moving || Boolean(edge.trial);
  const set = (patch: Partial<Draft>) => { setDraft((d) => ({ ...d, ...patch })); setLook(null); setSure(false); setSaid(null); };
  const wanted = settled(draft);
  const key = JSON.stringify(wanted);
  const checked = look?.of === key ? look.result : null;

  const review = () => work(async () => {
    if (typeof wanted === "string") throw new Error(wanted);
    setLook({ of: key, result: await write<Look>("network/preview", { settings: wanted }) });
  });
  const save = async () => {
    const state = await write<Edge>("network/save", { settings: wanted, expectedRevision: edge.revision });
    base.current = state.revision;
    return state;
  };
  const saved = () => work(async (): Promise<Said> => {
    await save();
    setLook(null); setSure(false);
    await load();
    return { tone: "success", text: "Saved. Reach still uses the address in use until you apply it." };
  });
  const apply = (from: () => Promise<{ revision: string }>) => work(async (): Promise<Said> => {
    const { revision } = await from();
    const begun = await write<{ origin: string; trialSeconds: number }>("network/apply", { expectedRevision: revision });
    setGoal({ origin: begun.origin, seconds: begun.trialSeconds });
    setLook(null); setSure(false); setMoving(true);
    void load();
    return null;
  });

  return (
    <>
      {goal && !edge.trial && (
        <Alert tone="info" title="Reach moves to the new address">
          <p>
            It is at <a href={goal.origin + HERE + "network"}>{goal.origin}</a> in a moment. Open it, sign in if you are asked to, and confirm it within {goal.seconds} seconds.
            Otherwise Reach goes back to {edge.origin} by itself, so you cannot lock yourself out.
          </p>
        </Alert>
      )}
      {edge.pendingApply && !goal && (
        <Panel title="Saved and not in use yet" intro={`Saved: ${edge.desiredOrigin}. In use: ${edge.origin}.`}>
          <Differences from={edge.active} to={edge.desired} rows={edge.certificates} />
          <Sure label="Apply what is saved" danger={false} disabled={locked}
            question={`Reach is put at ${edge.desiredOrigin} on trial. ${ends(edge)}`}
            run={() => void apply(async () => edge)} />
        </Panel>
      )}
      <Panel title={fields === "https" ? "Certificate and plain HTTP" : "Address and ports"}
        intro="Check, save and apply. A new address is on trial until you confirm it there.">
        <form className="reach-stack" onSubmit={submitted(() => void review())}>
          {fields === "network" && (
            <>
              <Text label="Service domain or IPv4 address" hint="The name people open, such as reach.example.com. It has to lead to this server." value={draft.host} set={(host) => set({ host })} maxLength={253} required disabled={locked} />
              <Text label="HTTPS port" value={draft.httpsPort} set={(httpsPort) => set({ httpsPort })} inputMode="numeric" maxLength={5} required disabled={locked} />
              <Text label="HTTP port" value={draft.httpPort} set={(httpPort) => set({ httpPort })} inputMode="numeric" maxLength={5} required disabled={locked || draft.http === "off"} />
              <Text label="Public HTTPS port (optional)" hint="Only when a router or proxy in front uses another port than this server." value={draft.publicPort} set={(publicPort) => set({ publicPort })} inputMode="numeric" maxLength={5} disabled={locked} />
            </>
          )}
          <Certificates value={draft.certificate} set={(certificate) => set({ certificate })} rows={edge.certificates} disabled={locked} />
          <Choice label="Plain HTTP" value={draft.http} set={(http) => set({ http: http as Http })} disabled={locked} options={HTTP}
            hint="Sign-in and AI clients always use HTTPS." />
          {draft.http === "trusted_proxy" && (
            <label className="dr-field">
              <span className="dr-field__label">Addresses of the reverse proxy, one per line</span>
              <textarea className="dr-input" rows={3} value={draft.trustedProxies} disabled={locked} onChange={(e) => set({ trustedProxies: e.target.value })} />
            </label>
          )}
          <div className="reach-actions">
            <Button type="submit" disabled={locked}>Check the change</Button>
            <Button type="button" variant="secondary" disabled={locked} onClick={() => set(drafted(edge.active))}>Fill in what is in use</Button>
          </div>
        </form>
        <Told said={said} />
        {checked && (
          <section className="reach-stack" aria-label="Review of the change">
            <h3>Review</h3>
            {typeof wanted !== "string" && <Differences from={edge.active} to={wanted} rows={edge.certificates} />}
            {checked.blockers.length > 0 && (
              <div role="alert"><p>This is not possible yet:</p><ul>{checked.blockers.map((text) => <li key={text}>{text}</li>)}</ul></div>
            )}
            {checked.warnings.length > 0 && <div><p>Know before you apply:</p><ul>{checked.warnings.map((text) => <li key={text}>{text}</li>)}</ul></div>}
            {checked.allowed && (
              <>
                <p>{ends(edge)}</p>
                <Check label="I understand what this change does" on={sure} set={setSure} disabled={locked} />
                <div className="reach-actions">
                  <Button disabled={locked || !sure} onClick={() => void apply(save)}>Save and apply</Button>
                  <Button variant="secondary" disabled={locked} onClick={() => void saved()}>Save for later</Button>
                </div>
              </>
            )}
          </section>
        )}
      </Panel>
    </>
  );
}

/** What is open and may be lost, in words. */
function ends(edge: Edge) {
  const browsers = edge.open.browsers.signed_in + edge.open.browsers.with_person, desktops = edge.open.desktops;
  return browsers + desktops === 0
    ? "Nothing is open on this server right now."
    : `Open on this server right now: ${browsers} browser${browsers === 1 ? "" : "s"} and ${desktops} desktop${desktops === 1 ? "" : "s"}. When the address changes, they end.`;
}

function Differences({ from, to, rows }: { from: Settings; to: Settings; rows: Certificate[] }) {
  const name = (id: string) => { const c = rows.find((row) => row.id === id); return c ? `${c.names.join(", ")} (${SOURCES[c.source] ?? c.source})` : id || "none"; };
  const show: [string, (s: Settings) => string][] = [
    ["Domain", (s) => s.host], ["HTTPS port", (s) => String(s.httpsPort)], ["HTTP port", (s) => String(s.httpPort)],
    ["Public HTTPS port", (s) => (s.publicPort ? String(s.publicPort) : "same as the HTTPS port")],
    ["Plain HTTP", (s) => HTTP.find(([key]) => key === s.http)?.[1] ?? s.http],
    ["Reverse proxies", (s) => (s.trustedProxies ?? []).join(", ") || "none"], ["Certificate", (s) => name(s.certificate)],
  ];
  const changed = show.filter(([, of]) => of(from) !== of(to));
  if (!changed.length) return <p>This is what is in use already.</p>;
  return <Facts rows={changed.map(([label, of]): [string, ReactNode] => [label, <><s>{of(from)}</s> → <strong>{of(to)}</strong></>])} />;
}

function Head({ edge, error, moving, admin }: { edge: Edge | null; error: string; moving: boolean; admin: Admin }) {
  const time = clock(admin.timezone);
  return (
    <>
      {error && !moving && !edge?.trial && <div role="alert"><Alert tone="critical" title="The address settings cannot be read">{error}</Alert></div>}
      {!edge && !error && <p role="status">Loading…</p>}
      {edge?.returning && (
        <div role="alert">
          <Alert tone={edge.returning.problem ? "critical" : "warning"} title={edge.returning.problem ? "The former address does not answer yet" : "Going back to the former address"}>
            <p>{edge.returning.gone} was given up. {edge.returning.reason} {edge.origin} is being put back{edge.returning.problem ? `, and that has not worked ${edge.returning.tries} ${edge.returning.tries === 1 ? "time" : "times"}. Reach goes on trying. The journal of reach-edge says why.` : "."}</p>
          </Alert>
        </div>
      )}
      {edge?.last?.outcome === "restored" && !edge.trial && !edge.returning && (
        <Alert tone="warning" title="The last change was taken back">
          <p>{edge.last.origin} was given up at {time(edge.last.time)}. {edge.last.reason}</p>
        </Alert>
      )}
    </>
  );
}

export function Network({ admin }: { admin: Admin }) {
  const { known, error, load, moving, setMoving } = useEdge();
  const { busy, said, work } = useWork();
  return (
    <>
      <Head edge={known} error={error} moving={moving} admin={admin} />
      {known && (
        <>
          <Trial edge={known} changed={() => void load()} />
          <Panel title="In use now">
            <Facts rows={[
              ["Reach", known.origin],
              ["For AI clients", known.origin + "/mcp"],
              ["Answers", <StatusBadge key="w" tone={known.working ? "success" : "critical"}>{known.working ? "Yes" : "No"}</StatusBadge>],
              ["HTTPS", `Port ${known.active.httpsPort}, ${known.listeners.https ? "listening" : "not listening"}`],
              ["HTTP", known.active.http === "off" ? "Off" : `Port ${known.active.httpPort}, ${known.listeners.http ? "listening" : "not listening"}`],
            ]} />
          </Panel>
          <Change edge={known} fields="network" moving={moving} setMoving={setMoving} load={load} />
          {known.former.length > 0 && (
            <Panel title="Former addresses" intro="They still lead people to the address in use. AI clients that were connected with one of them have to be connected again.">
              <ul>{known.former.map((origin) => <li key={origin}>{origin}</li>)}</ul>
              <Sure label="Stop serving them" question="Whoever opens a former address then gets no answer." disabled={busy || moving || Boolean(known.trial)}
                run={() => void work(async () => { await write("network/forget", {}); await load(); return { tone: "success", text: "Former addresses are not served any more." }; })} />
              <Told said={said} />
            </Panel>
          )}
        </>
      )}
    </>
  );
}

export function Https({ admin }: { admin: Admin }) {
  const { known, error, load, moving, setMoving } = useEdge();
  const used = known?.certificate;
  const time = clock(admin.timezone);
  return (
    <>
      <Head edge={known} error={error} moving={moving} admin={admin} />
      {known && (
        <>
          <Trial edge={known} changed={() => void load()} />
          <Panel title="Certificate in use">
            {used ? (
              <Facts rows={[
                ["For", used.names.join(", ")],
                ["Issued by", used.issuer],
                ["Valid until", `${time(used.notAfter)} · ${used.expired ? "expired" : `${used.daysLeft} days left`}`],
                ["Trusted by browsers", <StatusBadge key="t" tone={used.trusted ? "success" : "warning"}>{used.trusted ? "Yes" : "Not by itself"}</StatusBadge>],
                ["Renewal", used.renewable ? "By itself, or with Renew below" : "By hand: add a new certificate before this one ends"],
                ["SHA-256", <code key="f">{used.fingerprint}</code>],
              ]} />
            ) : <p>No certificate can be read.</p>}
          </Panel>
          <Change edge={known} fields="https" moving={moving} setMoving={setMoving} load={load} />
          <Supply edge={known} load={load} locked={moving || Boolean(known.trial)} />
        </>
      )}
    </>
  );
}

/** What of a chosen file is sent: its text, or why it cannot be used. */
type Picked = { text: string; name: string; why: string };
const NOTHING: Picked = { text: "", name: "", why: "" };
const PEM_MAX = 64 * 1024;
function Chosen({ of }: { of: Picked }) {
  return of.name ? <span role="status" className="reach-meta">{of.name}{of.why ? `: ${of.why}` : " will be sent."}</span> : null;
}

/** Three ways to a certificate. None changes what is served before it is chosen above and applied. */
function Supply({ edge, load, locked }: { edge: Edge; load: () => Promise<unknown>; locked: boolean }) {
  const { busy, said, work } = useWork();
  const host = edge.desired.host;
  const [mail, setMail] = useState(""), [name, setName] = useState(host), [agreed, setAgreed] = useState(false);
  const [chain, setChain] = useState<Picked>(NOTHING), [key, setKey] = useState<Picked>(NOTHING);
  const chosen = useRef({ chain: 0, key: 0 });
  const [names, setNames] = useState(host), [days, setDays] = useState("365");
  const off = locked || busy || edge.job?.state === "running";
  const added = async (done: { certificate: Certificate }): Promise<Said> => {
    await load();
    return { tone: "success", text: `The certificate for ${done.certificate.names.join(", ")} is ready. Choose it above, check and apply.` };
  };
  // What was chosen before is gone with the new choice, also when the new one cannot be used. A file that is read slowly does not
  // come back over one that was chosen after it.
  async function picked(files: FileList | null, which: "chain" | "key") {
    const set = which === "chain" ? setChain : setKey;
    const own = ++chosen.current[which];
    const file = files?.[0];
    set(NOTHING);
    if (!file) return;
    const refuse = (why: string) => own === chosen.current[which] && set({ text: "", name: file.name, why });
    if (file.size > PEM_MAX) return refuse(`It has ${Math.ceil(file.size / 1024)} KB, and a PEM file here has at most ${PEM_MAX / 1024} KB.`);
    let text: string;
    try { text = await file.text(); } catch { return refuse("It cannot be read. Choose it again."); }
    if (!text.includes("-----BEGIN ")) return refuse("It is not a PEM file.");
    if (own === chosen.current[which]) set({ text, name: file.name, why: "" });
  }
  return (
    <Panel title="Get a certificate" intro="A new certificate is only stored. It is used when you choose it above and apply.">
      <Told said={said} />
      {edge.job && (
        <Told said={{ tone: edge.job.state === "running" ? "info" : edge.job.state === "done" ? "success" : "critical", text: edge.job.message }} />
      )}
      {edge.certificate?.renewable && (
        <div className="reach-actions">
          <Button variant="secondary" disabled={off} onClick={() => void work(async () => { await write("network/renew", {}); await load(); })}>Renew the certificate in use</Button>
        </div>
      )}
      <details>
        <summary>Issue one with Let's Encrypt</summary>
        {edge.canIssue ? (
          <form className="reach-stack" onSubmit={submitted(() => void work(async () => { await write("network/issue", { host: name.trim().toLowerCase(), email: mail.trim(), agreed }); await load(); }))}>
            <p className="reach-meta">The name has to lead to this server and port 80 has to be reachable from the internet.</p>
            <Text label="Public name" value={name} set={setName} maxLength={253} required disabled={off} />
            <Text label="E-mail for expiry notices" type="email" value={mail} set={setMail} maxLength={254} required disabled={off} />
            <Check label={<>I accept the <a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener noreferrer">terms of Let's Encrypt</a></>} on={agreed} set={setAgreed} disabled={off} />
            <Button type="submit" disabled={off || !agreed}>Issue certificate</Button>
          </form>
        ) : <p>This server has no certbot, so it cannot ask Let's Encrypt. Import a certificate instead.</p>}
      </details>
      <details>
        <summary>Import one</summary>
        <form className="reach-stack" onSubmit={submitted(() => void work(async () => {
          const sent = { chain: chain.text, key: key.text };
          chosen.current.key += 1;
          setKey(NOTHING);
          return added(await write("network/import", sent));
        }))}>
          <p className="reach-meta">PEM files: the certificate with its chain, and its private key. The key is stored on this server only and is never shown again.</p>
          <label className="dr-field"><span className="dr-field__label">Certificate file</span><input type="file" accept=".pem,.crt,.cer" disabled={off} onChange={(e) => void picked(e.target.files, "chain")} /><Chosen of={chain} /></label>
          <label className="dr-field"><span className="dr-field__label">Private key file</span><input type="file" accept=".pem,.key" disabled={off} onChange={(e) => void picked(e.target.files, "key")} /><Chosen of={key} /></label>
          <Button type="submit" disabled={off || !chain.text || !key.text}>Import certificate</Button>
        </form>
      </details>
      <details>
        <summary>Make one on this server</summary>
        <form className="reach-stack" onSubmit={submitted(() => void work(async () => added(await write("network/make", { names: names.split(/[\s,]+/).filter(Boolean), days: Number(days) }))))}>
          <p className="reach-meta">For tests and closed networks. Browsers warn about it, and ChatGPT and Claude do not connect to it.</p>
          <Text label="Names and addresses, separated by commas" value={names} set={setNames} required disabled={off} />
          <Text label="Valid for days" value={days} set={setDays} inputMode="numeric" maxLength={4} required disabled={off} />
          <Button type="submit" disabled={off}>Make certificate</Button>
        </form>
      </details>
    </Panel>
  );
}
