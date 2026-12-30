import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button } from "@datarelay-labs/foundation";
import { ItemList, ListRow } from "../ui";
import { backToApplication, applicationDraft } from "../pages/applicationDraft";
import { isStale, write } from "./api";
import { Facts, Panel, submitted, Text, Told, useArea, useWork, type Said } from "./parts";
import { clock } from "./time";

type Row = { value: string; applications: string[] };
type Approved = { address: string; key: string; applications: string[] };
type State = { readable: boolean; networks: Row[]; names: Row[] | null; certificates: Approved[]; outside: string[] };
type Impact = { applications: string[]; people: number; browsers: number; review?: string };
type Done = Impact & { value: string; warning?: string | null };
type Shown = {
  address: string; reached: string; subject: string; issuer: string; names: string[]; notBefore: string; notAfter: string;
  certificate: string; trusted: boolean; namesIt: boolean; approved: boolean | null;
};
/** A change that is looked at before it is made. */
type Asked = {
  action: "change-network" | "remove-network" | "add-name" | "remove-name" | "every-name" | "withdraw" | "approve";
  /** The entry it is about, and what is sent. */
  of: string; body: Record<string, string>;
  /** What the button that makes it says, and what is said when it is made. */
  label: string; said: string; danger: boolean; impact?: Impact;
};

const AREA = "application-access";
const named = (names: string[]) => names.length > 5 ? `${names.slice(0, 5).join(", ")} and ${names.length - 5} more` : names.join(", ");
const used = (applications: string[]) => applications.length ? named(applications) : "No registered application";
const browsers = (count: number) => (count === 1 ? "1 open browser" : `${count} open browsers`);
/** A digest is compared by eye, so it is shown in groups. */
const grouped = (digest: string) => digest.match(/.{1,8}/g)?.join(" ") ?? digest;

/** What a change takes away, before it is made. */
function loses({ applications, people, browsers: open }: Impact) {
  const parts = [];
  if (applications.length) {
    parts.push(`${named(applications)} cannot be opened any more, by ${people === 1 ? "the 1 person" : `the ${people} people`} who registered ${applications.length === 1 ? "it" : "them"}. ${applications.length === 1 ? "It stays" : "They stay"} registered, and saved sign-ins are kept.`);
  }
  if (open) parts.push(`${browsers(open)} ${open === 1 ? "ends" : "end"}.`);
  return parts.length ? parts.join(" ") : "No registered application is affected.";
}
function came({ browsers: ended, warning }: Done, what: string): Said {
  return warning ? { tone: "warning", text: warning } : { tone: "success", text: `${what}${ended ? `, and ${browsers(ended)} ended` : ""}. It holds now; nothing was restarted.` };
}

/** Which applications Reach may open: by network, by name, and by certificate. */
export function ApplicationAccess() {
  const { state, error, load } = useArea<State>(AREA);
  const { busy, said, setSaid, work } = useWork();
  const [going] = useState(applicationDraft);
  const [network, setNetwork] = useState(going?.part === "NETWORK_OUTSIDE" ? going.value : "");
  const [name, setName] = useState(going?.part === "NAME_OUTSIDE" ? going.value : "");
  const [address, setAddress] = useState(going?.part === "CERTIFICATE_OUTSIDE" ? going.value : "");
  const [shown, setShown] = useState<Shown | null>(null);
  const [asked, setAsked] = useState<Asked | null>(null);
  const [changed, setChanged] = useState(false);
  const time = clock();
  const field = useRef<HTMLDivElement>(null);
  const editing = asked?.action === "change-network" && !asked.impact ? asked.of : "";
  useEffect(() => { if (editing) field.current?.querySelector("input")?.focus(); }, [editing]);
  const fixed = busy || !state?.readable;

  const add = () => work(async () => {
    const done = await write<Done>(AREA + "/add-network", { value: network });
    setNetwork(""); setChanged(true);
    await load();
    return came(done, `${done.value} is allowed`);
  });
  const look = () => work(async () => {
    setShown(null); setAsked(null);
    setShown(await write<Shown>(AREA + "/look", { address }));
  });
  const preview = (next: Asked) => work(async () => {
    setAsked({ ...next, impact: await write<Impact>(`${AREA}/preview-${next.action}`, next.body) });
  });
  const make = (next: Asked) => work(async () => {
    // It is done only as it was shown here. When something was opened or closed meanwhile, it is shown again.
    let done: Done;
    try {
      done = await write<Done>(`${AREA}/${next.action}`, { ...next.body, ...(next.impact?.review ? { review: next.impact.review } : {}) });
    } catch (cause) {
      if (isStale(cause)) {
        const { impact: _, ...again } = next;
        setAsked(next.action === "approve" ? null : again);
        if (next.action === "approve") setShown(null);
        await load();
      }
      throw cause;
    }
    setAsked(null); setShown(null); setChanged(true);
    if (next.action === "add-name") setName("");
    if (next.action === "approve") setAddress("");
    await load();
    return came(done, next.said);
  });
  const begin = (next: Asked | null) => { setSaid(null); setAsked(next); };
  const step = (next: Asked) => { begin(null); void preview(next); };

  /** The step in which a change is agreed to, in the part of the page it is about. */
  const agree = (actions: Asked["action"][]): ReactNode => asked && actions.includes(asked.action) && (
    <form className="reach-stack" aria-label={asked.label} onSubmit={submitted(() => void (asked.impact ? make(asked) : preview(asked)))}>
      {asked.action === "change-network" && (
        <div ref={field}>
          <Text label={`New network instead of ${asked.of}`} value={asked.body.value ?? ""} maxLength={64} required disabled={busy}
            set={(value) => setAsked({ ...asked, body: { from: asked.of, value }, said: `${value.trim()} is allowed instead of ${asked.of}`, impact: undefined })} />
        </div>
      )}
      {asked.impact && <p role="status">{asked.action === "change-network" ? "" : `${asked.label}: `}{loses(asked.impact)}</p>}
      <div className="reach-actions">
        <Button type="submit" disabled={busy} variant={asked.impact && (asked.danger || asked.impact.applications.length > 0) ? "danger" : "primary"}>
          {busy ? "Working…" : asked.impact ? asked.label : "See what changes"}
        </Button>
        <Button type="button" variant="secondary" disabled={busy} onClick={() => begin(null)}>Cancel</Button>
      </div>
    </form>
  );
  const row = (value: string, applications: string[], action: ReactNode, title?: ReactNode) => (
    <ListRow key={value} title={title ?? <span className="reach-address">{value}</span>} meta={used(applications)} action={asked?.of !== value && <div className="reach-actions">{action}</div>} />
  );
  const button = (label: string, of: string, run: () => void) => <Button variant="secondary" disabled={fixed} aria-label={`${label} ${of}`} onClick={run}>{label}</Button>;

  return (
    <>
      {going && (
        <section className="reach-stack" aria-label="Adding an application">
          <p>You were adding <strong>{going.name || going.address}</strong>. {changed ? "Go on to see whether anything else is in the way." : going.part === "CERTIFICATE_OUTSIDE" ? "Look at its certificate below and approve it, then go on." : "Allow it below, then go on."} What you entered is kept.</p>
          <div className="reach-actions">
            <Button variant={changed ? "primary" : "secondary"} onClick={() => location.assign(backToApplication)}>{changed ? "Go on with the application" : "Back to the application"}</Button>
          </div>
        </section>
      )}
      <Told said={said ?? (error ? { tone: "critical", text: error } : null)} />
      {state && !state.readable && <p role="alert">The state this is kept in cannot be read. What is shown here stays in force, and nothing of it can be changed until a backup is restored.</p>}
      {state && state.outside.length > 0 && <p>Registered, but not allowed, so nobody can open {state.outside.length === 1 ? "it" : "them"}: <strong>{named(state.outside)}</strong>.</p>}
      {!state && !error && <div role="status">Looking up the applications…</div>}
      {state && (
        <>
          <Panel title="Private networks" intro="Applications on the public internet need no entry. One in a private network is opened only when its address lies in one of these. A change holds at once for everybody, and nothing is restarted.">
            {!state.networks.length && <p>None. Reach opens applications on the public internet only.</p>}
            <ItemList>{state.networks.map(({ value, applications }) => row(value, applications, <>
              {button("Change", value, () => begin({ action: "change-network", of: value, body: { from: value, value }, label: "Change network", said: "", danger: false }))}
              {button("Remove", value, () => step({ action: "remove-network", of: value, body: { value }, label: `Remove ${value}`, said: `${value} is not allowed any more`, danger: true }))}
            </>))}</ItemList>
            {agree(["change-network", "remove-network"])}
            <form className="reach-stack" aria-label="Allow a network" onSubmit={submitted(() => void add())}>
              <Text label="Address or network" hint="One server: 10.20.30.5. A network: 10.20.30.0/24. Allow only what holds your applications." value={network} set={setNetwork} maxLength={64} required disabled={fixed} />
              <div className="reach-actions"><Button type="submit" disabled={fixed}>{busy ? "Working…" : "Allow network"}</Button></div>
            </form>
          </Panel>
          <Panel title="Names" intro={state.names ? "Only applications with one of these names are opened." : "Applications may have any name. Enter one to allow only the names you list."}>
            {state.names && !state.names.length && <p>None. No application can be opened until you allow a name.</p>}
            {state.names && <ItemList>{state.names.map(({ value, applications }) => row(value, applications,
              button("Remove", value, () => step({ action: "remove-name", of: value, body: { value }, label: `Remove ${value}`, said: `${value} is not allowed any more`, danger: true }))))}</ItemList>}
            {agree(["remove-name", "add-name", "every-name"])}
            <form className="reach-stack" aria-label="Allow a name" onSubmit={submitted(() => step({ action: "add-name", of: "", body: { value: name }, label: state.names ? "Allow name" : "Allow only listed names", said: `${name.trim()} is allowed`, danger: false }))}>
              <Text label="Host name" hint="One name: app.example.com. Every name below a domain: *.example.com." value={name} set={setName} maxLength={253} required disabled={fixed} />
              <div className="reach-actions">
                <Button type="submit" disabled={fixed}>{busy ? "Working…" : state.names ? "Allow name" : "See what changes"}</Button>
                {state.names && <Button type="button" variant="secondary" disabled={fixed} onClick={() => step({ action: "every-name", of: "", body: {}, label: "Allow every name", said: "Applications may have any name", danger: false })}>Allow every name</Button>}
              </div>
            </form>
          </Panel>
          <Panel title="Approved certificates" intro="A certificate of a public authority needs no approval. One that a server or a company made itself does: Reach then connects only while the server keeps that key.">
            {!state.certificates.length && <p>None.</p>}
            <ItemList>{state.certificates.map(({ address: at, key, applications }) => row(at, applications, <>
              {button("Look at", at, () => { setAddress(at); setShown(null); setAsked(null); void work(async () => { setShown(await write<Shown>(AREA + "/look", { address: at })); }); })}
              {button("Withdraw", at, () => step({ action: "withdraw", of: at, body: { value: at }, label: `Withdraw the approval of ${at}`, said: `The approval of ${at} is withdrawn`, danger: true }))}
            </>, <><span className="reach-address">{at}</span> <code className="reach-digest">{key.replace("sha256//", "")}</code></>))}</ItemList>
            {agree(["withdraw"])}
            <form className="reach-stack" aria-label="Look at a certificate" onSubmit={submitted(() => void look())}>
              <Text label="Address of the application" hint="Such as https://dp.example.com. Reach asks the server for its certificate and shows it. Nothing is approved by looking." value={address} set={(value) => { setAddress(value); setShown(null); if (asked?.action === "approve") setAsked(null); }} maxLength={300} required disabled={fixed} inputMode="url" />
              <div className="reach-actions"><Button type="submit" variant={shown ? "secondary" : "primary"} disabled={fixed}>{busy ? "Working…" : "Look at the certificate"}</Button></div>
            </form>
            {shown && (
              <section className="reach-stack" aria-label={`Certificate of ${shown.address}`}>
                <strong>{shown.approved ? "The server shows the certificate that is approved" : shown.approved === false ? "The server shows another key than the approved one" : shown.trusted ? "This certificate is trusted already. There is nothing to approve." : "No authority this server trusts vouches for this certificate"}</strong>
                <Facts rows={[
                  ["Server", `${shown.address}, at ${shown.reached}`],
                  ["Certificate for", shown.subject || "Not stated"],
                  ["Names", shown.names.length ? shown.names.join(", ") : "None"],
                  ["Issued by", shown.issuer === shown.subject ? "The server itself" : shown.issuer || "Not stated"],
                  ["Valid", `${time(shown.notBefore)} to ${time(shown.notAfter)}`],
                  ["SHA-256", <code className="reach-digest">{grouped(shown.certificate)}</code>],
                ]} />
                {!shown.namesIt && <p>It was not issued for this address. Approve it only when you know why.</p>}
                {!shown.approved && !(shown.trusted && shown.approved === null) && (asked?.action === "approve" ? agree(["approve"]) : (
                  <>
                    <p className="reach-meta">Only you can say that this is the right server. Compare the SHA-256 with the one on the server before you approve it.</p>
                    <div className="reach-actions"><Button disabled={fixed} onClick={() => step({ action: "approve", of: "", body: { address: `https://${shown.address}`, certificate: shown.certificate }, label: "Approve this certificate", said: `The certificate of ${shown.address} is approved`, danger: false })}>Approve this certificate</Button></div>
                  </>
                ))}
              </section>
            )}
          </Panel>
        </>
      )}
    </>
  );
}
