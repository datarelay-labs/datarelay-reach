import { useEffect, useState } from "react";
import { Button } from "@datarelay-labs/foundation";
import { outside, write } from "../admin/api";
import { Facts, submitted, Sure, Text, Told, useArea, useWork, type Said } from "../admin/parts";
import { clock } from "../admin/time";
import { ItemList, KeyValueList, ListRow } from "../ui";
import { draft, keep, NETWORKS } from "./desktopDraft";

export const DESKTOP_KIND = "Remote Desktop (RDP)";
type Setting = { id: string; name: string; host: string; port: number; certificate: string; managed: boolean; outside: boolean };
type Desktops = {
  /** Whether this server opens desktops at all, and whether the person's account may. */
  offered: boolean; allowed: boolean;
  mine: { id: string; name: string }[];
  mayRegister: boolean; registered?: Setting[]; networks?: string[];
};
type Shown = { certificate: string; subject: string; notAfter: string | null };

const open = (id?: string) => location.assign("/native-login/member/" + (id ? `?app=desktop-${encodeURIComponent(id)}` : ""));
/** A digest is compared by eye, so it is shown in groups. */
const grouped = (digest: string) => digest.match(/.{1,8}/g)?.join(" ") ?? digest;

/** Name, address and port of a desktop. It is looked at first, and registered with the certificate that was accepted. */
function DesktopForm({ now, networks, cancel }: { now?: Setting; networks: string[]; cancel: () => void }) {
  // Somebody who comes back from allowing the network finds what they had entered.
  const [before] = useState(() => { const kept = draft(); return kept && kept.id === now?.id ? kept : null; });
  useEffect(() => { if (before) keep(null); }, []);
  const [name, setName] = useState(before?.name ?? now?.name ?? "");
  const [host, setHost] = useState(before?.host ?? now?.host ?? "");
  const [port, setPort] = useState(before?.port ?? String(now?.port ?? 3389));
  const [blocked, setBlocked] = useState<string | null>(null);
  const [shown, setShown] = useState<Shown | null>(null);
  const [kept, setKept] = useState("");
  const { busy, said, work } = useWork();
  const time = clock();
  const place = () => ({ host: host.trim(), port: Number(port) });
  const valid = /^\d{1,5}$/.test(port.trim()) && Number(port) > 0 && Number(port) < 65536;
  // Only the name changes: what was accepted for this address still holds.
  const renamed = !!now && place().host.toLowerCase() === now.host && place().port === now.port;
  const elsewhere = (set: (value: string) => void) => (value: string) => { set(value); setShown(null); setBlocked(null); };
  /** Asks the server, and remembers when only the network is in the way. */
  const ask = async <T,>(path: string, body: unknown) => {
    setBlocked(null);
    try {
      return await write<T>(path, body);
    } catch (cause) {
      setBlocked(outside(cause));
      throw cause;
    }
  };
  const allow = () => {
    keep({ ...(now ? { id: now.id } : {}), name, host: host.trim(), port, outside: blocked ?? "" });
    location.assign(NETWORKS);
  };
  const check = () => work(async (): Promise<Said | void> => {
    if (!valid) return { tone: "critical", text: "A port is a number from 1 to 65535. Remote Desktop uses 3389 unless it was changed." };
    setShown(await ask<Shown>("desktops/check", place()));
  });
  const save = (certificate: string) => work(async (): Promise<Said | void> => {
    const answer = await ask<{ id: string; warning?: string | null }>(now ? "desktops/change" : "desktops/add",
      { ...(now ? { id: now.id } : {}), name, ...place(), certificate });
    if (!answer.warning) return open(answer.id);
    setKept(answer.id);
    return { tone: "warning", text: answer.warning };
  });
  if (kept) return <><Told said={said} /><div><Button onClick={() => open(kept)}>Show my applications</Button></div></>;
  return (
    <form className="reach-stack" aria-label={now ? "Change desktop" : "Register a desktop"}
      onSubmit={submitted(() => void (shown ? save(shown.certificate) : renamed ? save(now.certificate) : check()))}>
      <Told said={said} />
      {blocked !== null && <div className="reach-actions"><Button type="button" disabled={busy} onClick={allow}>Allow this network</Button><span className="reach-meta">What you entered is kept, and you come back here.</span></div>}
      <Text label="Name" hint="How it is listed, for you and for whoever you give it to." value={name} set={setName} maxLength={64} required disabled={busy} />
      <Text label="Host name or IP address" hint={"Such as desk.example.com or 10.0.0.5." + (networks.length && networks.length < 6 ? ` Allowed now: ${networks.join(", ")}.` : "")}
        value={host} set={elsewhere(setHost)} maxLength={253} required disabled={busy} />
      <Text label="Port" value={port} set={elsewhere(setPort)} maxLength={5} inputMode="numeric" required disabled={busy} />
      {shown && (
        <section className="reach-stack" aria-label="Certificate of the desktop">
          <strong>{now ? (shown.certificate === now.certificate ? "The desktop answers with the certificate you accepted" : "The desktop answers with another certificate") : "The desktop answers"}</strong>
          <Facts rows={[
            ["Certificate for", shown.subject || "Not stated"],
            ["Valid until", shown.notAfter ? time(shown.notAfter) : "Not stated"],
            ["SHA-256", <code className="reach-digest">{grouped(shown.certificate)}</code>],
          ]} />
          <p className="reach-meta">A desktop usually makes its own certificate, so only you can say that this is the right computer. Compare the SHA-256 with the one on the computer when in doubt. From now on Reach connects only while it stays the same.</p>
        </section>
      )}
      <div className="reach-actions">
        <Button type="submit" disabled={busy}>
          {busy ? (shown || renamed ? "Saving…" : "Looking at the desktop…") : shown ? (now ? "Accept and save" : "Accept and register") : renamed ? "Save" : "Check the desktop"}
        </Button>
        {renamed && !shown && <Button type="button" variant="secondary" disabled={busy} onClick={() => void check()}>Look for a new certificate</Button>}
        <Button type="button" variant="secondary" disabled={busy} onClick={cancel}>Cancel</Button>
      </div>
    </form>
  );
}

/** Remote Desktop in "Add application": what the person was given, and for a Platform Administrator the form for a new one. */
export function AddDesktop({ cancel }: { cancel: () => void }) {
  const { state, error } = useArea<Desktops>("desktops");
  const back = <div className="reach-actions"><Button variant="secondary" onClick={cancel}>Cancel</Button></div>;
  if (error) return <><Told said={{ tone: "critical", text: error }} />{back}</>;
  if (!state) return <div role="status">Looking for your desktops…</div>;
  if (!state.offered) return <><p>Remote Desktop is not set up on this server. The operator of the server sets it up.</p>{back}</>;
  if (!state.allowed) return <><p>RDP is off for your account or your group. {state.mayRegister ? "Turn it on under Administration, Users." : "Your group administrator can allow it."}</p>{back}</>;
  return (
    <>
      {state.mine.length > 0 && (
        <section className="reach-stack" aria-label="Desktops you were given">
          <h3>Desktops you were given</h3>
          <ItemList>{state.mine.map((d) => (
            <ListRow key={d.id} title={d.name} meta={DESKTOP_KIND} action={<Button variant="secondary" aria-label={`Open ${d.name}`} onClick={() => open(d.id)}>Open</Button>} />
          ))}</ItemList>
        </section>
      )}
      {state.mayRegister ? (
        <>
          {state.mine.length > 0 && <h3>Register another desktop</h3>}
          <DesktopForm networks={state.networks ?? []} cancel={cancel} />
          <p className="reach-meta">It is given to you. Who else may use it is chosen for each user under <a href="/native-login/member/portal/administration/users">Users</a>. Where a desktop may be is set under <a href={NETWORKS}>Remote Desktop networks</a>.</p>
        </>
      ) : (
        <>
          <p>{state.mine.length ? "Is another one missing? " : "No desktop was given to you yet. "}A Platform Administrator registers a desktop and gives it to you.</p>
          {back}
        </>
      )}
    </>
  );
}

/** What is registered of one desktop, with what the person may do about it. Where it lies is shown to administrators only. */
export function DesktopRegistration({ id, name }: { id: string; name: string }) {
  const { state, error } = useArea<Desktops>("desktops");
  const [editing, setEditing] = useState(() => draft()?.id === id);
  const { busy, said, setSaid, work } = useWork();
  const mine = state?.registered?.find((d) => d.id === id);
  const test = () => work(async (): Promise<Said> => ({ tone: "success", text: (await write<{ message: string }>("desktops/test", { id })).message }));
  const remove = () => work(async (): Promise<Said | void> => {
    const { warning } = await write<{ warning?: string | null }>("desktops/delete", { id });
    if (warning) return { tone: "warning", text: warning };
    open();
  });
  return (
    <section className="reach-stack">
      <header className="reach-line"><h3>Manage</h3></header>
      <Told said={said ?? (error ? { tone: "critical", text: error } : null)} />
      {mine?.outside && !editing && <p role="status">Reach does not connect to this desktop: {mine.host} lies in no allowed network. Allow it under <a href={NETWORKS}>Remote Desktop networks</a>.</p>}
      {editing && mine ? <DesktopForm now={mine} networks={state?.networks ?? []} cancel={() => setEditing(false)} /> : (
        <>
          <div className="reach-actions">
            <Button variant="secondary" disabled={busy} onClick={() => void test()}>{busy ? "Working…" : "Test the desktop"}</Button>
            {mine?.managed && <Button variant="secondary" disabled={busy} onClick={() => { setSaid(null); setEditing(true); }}>Change registration</Button>}
            {mine?.managed && <Sure label="Delete desktop" disabled={busy} run={() => void remove()}
              question={`“${name}” is deleted for everybody it was given to, and what is open on it ends now.`} />}
          </div>
          {mine && !mine.managed && <p>This desktop is set in the server's configuration file. The operator of the server changes and removes it there.</p>}
          {state && !mine && <p className="reach-meta">A Platform Administrator registered this desktop and gave it to you. Only they can change or delete it.</p>}
          {mine && <details><summary>Where it is</summary>
            <KeyValueList rows={[["Address", mine.host], ["Port", String(mine.port)], ["Certificate starts with", mine.certificate.slice(0, 12)],
              ["Set in", mine.managed ? "Reach" : "The configuration file of the server"]]} /></details>}
          {mine && <p className="reach-meta">Who may use it is chosen for each user under <a href="/native-login/member/portal/administration/users">Users</a>.</p>}
        </>
      )}
    </section>
  );
}
