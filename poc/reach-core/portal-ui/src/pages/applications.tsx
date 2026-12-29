import { useEffect, useState, type ReactNode, type MouseEvent } from "react";
import { Button, Card } from "@datarelay-labs/foundation";
import type { Connection, ConnectionState, Block, DesktopSession, Post } from "../model";
import { write } from "../admin/api";
import { submitted, Text, Told, useWork, type Said } from "../admin/parts";
import { ActionMenu, DetailPanel, ItemList, KeyValueList, ListRow, PageSection, StatePill } from "../ui";
import { Form, Section } from "../ui/forms";
import { AddApplication } from "./add";
import { DESKTOP_KIND, DesktopRegistration } from "./desktops";

type Entry = { id?: string; title: string; sections: Block[] };
function application(card: Entry) {
  const [registration, authentication, work] = card.sections;
  const id = card.id!;
  const desktop = registration.kind === "Desktop target";
  const op = (block: Block, action: string) =>
    block.forms?.find((form) => form.fields.some((field) => field.name === "action" && field.value === action));
  return {
    id,
    key: id.replace(/^site-/, ""),
    desktop,
    registration,
    authentication,
    work,
    connection: authentication.connection!,
    native: work.connection,
    editable: !!op(registration, "update"),
    name: desktop ? card.title.replace(/^IronRDP · /, "") : card.title,
    kind: desktop ? DESKTOP_KIND : registration.kind === "DP" ? "Stellar Cyber DP" : "Web application",
    remove: op(registration, "remove"),
    login: op(authentication, "login"),
    disconnect: op(authentication, "disconnect"),
    close: op(work, "close"),
  };
}
type App = ReturnType<typeof application>;

/** Sign-in happens in another tab. When you come back to this one, reload it once so it shows the result. */
function useRefreshOnReturn(armed: boolean) {
  useEffect(() => {
    if (!armed) return;
    let away = false;
    const back = () => {
      if (away && document.visibilityState === "visible") location.reload();
    };
    const leave = () => {
      away = true;
    };
    const change = () => (document.visibilityState === "hidden" ? leave() : back());
    window.addEventListener("blur", leave);
    window.addEventListener("focus", back);
    document.addEventListener("visibilitychange", change);
    return () => {
      window.removeEventListener("blur", leave);
      window.removeEventListener("focus", back);
      document.removeEventListener("visibilitychange", change);
    };
  }, [armed]);
}
const waiting = (session: DesktopSession) => session.state === "none" || session.state === "disconnected";

/** The sign-in forms of a desktop, by the Work and the generation they are for. */
function desktopLogins(app: App) {
  const logins = new Map<string, Post>();
  for (const form of app.authentication.forms ?? []) {
    const fields = Object.fromEntries(form.fields.map(({ name, value }) => [name, value]));
    if (form.action !== "/native-login/member/portal" || form.fields.length !== 6 ||
        "desktop-" + fields.id !== app.id || fields.site !== "" ||
        fields.action !== "login" || fields.surface !== "desktop" ||
        !fields.work || !fields.generation) continue;
    logins.set(JSON.stringify([fields.work, fields.generation]), form);
  }
  return logins;
}

const saved: Record<string, string> = {
  Saved: "Saved, and used again in later Work", SavePending: "Being saved", SaveIncomplete: "Not saved. The next Work asks for it again",
  Restored: "Restored from the saved sign-in", "Not applicable": "Nothing saved", Unknown: "Unknown",
};
const holds = (owner: string) => (/^(no one|none)$/i.test(owner) ? "Nobody" : /^human/i.test(owner) ? "You" : /^ai/i.test(owner) ? "Your AI client" : owner);

/** What the registration says, and the form to change it in the same place. */
function Registration({ app }: { app: App }) {
  const c = app.connection.registration;
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(c.alias);
  const [address, setAddress] = useState(c.reference);
  const { busy, said, work } = useWork();
  const save = () => work(async () => {
    const { id } = await write<{ id: string }>("applications/change", { id: app.key, name, address });
    location.assign(`/native-login/member/?app=${encodeURIComponent(id)}`);
  });
  const test = () => work(async (): Promise<Said> => ({ tone: "success", text: (await write<{ message: string }>("applications/test", { id: app.key })).message }));
  const account = app.registration.account;
  return (
    <section className="reach-stack">
      <header className="reach-line"><h3>Registration</h3>
        {app.remove && <ActionMenu label="Registration"><Form form={app.remove} variant="danger" label="Delete application" /></ActionMenu>}
      </header>
      <Told said={said} />
      {editing ? (
        <form className="reach-stack" aria-label="Change registration" onSubmit={submitted(() => void save())}>
          <Text label="Name" value={name} set={setName} maxLength={300} required disabled={busy} />
          <Text label="Address" hint="Another address ends what is open and forgets the saved sign-in, because it is another application." value={address} set={setAddress} maxLength={300} required disabled={busy} inputMode="url" />
          <div className="reach-actions">
            <Button type="submit" disabled={busy}>Save</Button>
            <Button type="button" variant="secondary" disabled={busy} onClick={() => { setEditing(false); setName(c.alias); setAddress(c.reference); }}>Cancel</Button>
          </div>
        </form>
      ) : (
        <>
          <KeyValueList rows={[["Type", app.kind], ["Name", c.alias], ["Address", c.reference],
            ...(account ? [["DP account", `${account} (as entered; the DP decides who signed in)`] as [string, string]] : [])]} />
          {app.editable && (
            <div className="reach-actions">
              <Button variant="secondary" disabled={busy} onClick={() => setEditing(true)}>Change name or address</Button>
              <Button variant="secondary" disabled={busy} onClick={() => void test()}>Test the address</Button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function Detail({ app, viewers }: { app: App; viewers: Map<string, string> }) {
  const { connection: c, native } = app;
  const [started, setStarted] = useState(false);
  useRefreshOnReturn(started || !!c.progress || (!app.desktop && c.status === "action_required") || c.works.some(w => !!w.progress || w.next_action === "Open trusted viewer"));
  const logins = desktopLogins(app);
  const a = c.target_auth;
  const single = c.kind === "rdp" && c.works.length === 1 && c.next_action === "Sign in";
  function action(state: ConnectionState, work?: Connection["works"][number]) {
    const label = state.next_action;
    // One thing stands out at a time: what the top asks for, not each row below it.
    const quiet = work && !single ? "secondary" : "primary";
    if (label === "Refresh" || label === "Check status")
      return <Button type="button" variant="secondary" onClick={() => location.reload()}>{label}</Button>;
    if (label === "Open trusted viewer") {
      const url = viewers.get(app.key + (work ? ":" + work.id : ""));
      return url ? <Button type="button" variant={quiet} onClick={() => { setStarted(true); window.open(url, "_blank", "noopener"); }}>{label}</Button>
        : <Button type="button" variant="secondary" onClick={() => location.reload()}>Refresh</Button>;
    }
    if (label === "Choose a Work to sign in")
      return <Button type="button" onClick={() => document.getElementById("connection-works")?.focus()}>{label}</Button>;
    if (label === "Sign in" && work) {
      const session = app.authentication.sessions?.find(s =>
        s.work_id === work.id && s.login_generation === work.generation && waiting(s));
      const post = session && logins.get(JSON.stringify([work.id, work.generation]));
      return post ? <Form form={post} variant={quiet} newTab note={c.impacts.login} onSubmit={() => setStarted(true)} /> : "Refresh to check this Work";
    }
    if (!work && app.login && !app.desktop && ["Start sign-in", "Sign in again"].includes(label)) {
      // Nothing waits for it, so it does not stand out as the thing to do.
      const optional = state.status === "ready";
      return <Form form={app.login} newTab label={optional ? "Sign in to this site" : label} variant={optional ? "secondary" : "primary"} onSubmit={() => setStarted(true)} />;
    }
    return <strong>{label}</strong>;
  }
  // To look at what the AI does takes nothing from it, so it stands beside what asks to be done and never in its place.
  function watch(state: ConnectionState, work?: Connection["works"][number]) {
    const url = viewers.get(app.key + (work ? ":" + work.id : ""));
    return url && state.next_action !== "Open trusted viewer"
      ? <Button type="button" variant="secondary" aria-label={"Watch AI in " + (work?.label ?? app.name)} onClick={() => { window.open(url, "_blank", "noopener"); }}>Watch AI</Button>
      : null;
  }
  const open = c.works.length;
  return <DetailPanel>
    <header className="reach-stack">
      <div className="reach-line"><h2>{app.name}</h2><StatePill status={c.status} label={c.label} /></div>
      <div>{c.reason}{c.progress && ` · ${c.progress}`}</div>
      {action(c, single ? c.works[0] : undefined)}
      {!open && watch(c)}
      {native && <div className="reach-field reach-stack">
        <div className="reach-line"><strong>Native API</strong><StatePill status={native.status} label={native.label} /></div>
        <div>{native.reason}</div>
        {native.status !== "connected" && native.status !== "ready" && <div>Next: {native.next_action}</div>}
        {native.status === "connected" && <div className="reach-meta">Checked in {native.target_auth.scope}</div>}
        <div className="reach-meta">{native.impacts.writes}</div>
      </div>}
    </header>
    <section className="reach-stack">
      <header className="reach-line"><h3>How things stand</h3>
        {app.disconnect && c.status !== "ready" && <ActionMenu label="Saved sign-in"><Form form={app.disconnect} variant="danger" /></ActionMenu>}
      </header>
      <KeyValueList rows={[
        [app.desktop ? "Windows sign-in" : "Sign-in to the application", `${c.label} · ${a.evidence}`],
        ...(app.desktop ? [] : [["Saved sign-in", saved[a.save_phase] ?? a.save_phase] as [string, string]]),
        [app.desktop ? "Desktop session" : "Browser", open ? `Open in ${open === 1 ? c.works[0].label : `${open} Works`}` : "Not open. Your AI client opens it when it needs it"],
        ["In control", open || holds(a.control_owner) !== "Nobody" ? holds(a.control_owner) : "Nobody, because nothing is open"],
        ["AI clients", c.ai_access],
      ]} />
      <div className="reach-meta">Your sign-in to Reach, the connection of an AI client and the sign-in to this application are three separate things. <a href="/native-login/member/portal/clients">AI clients</a></div>
    </section>
    <section className="reach-stack" id="connection-works" tabIndex={-1}>
      <header className="reach-line"><h3>Work</h3>
        {app.close && open > 0 && <ActionMenu label="Work"><Form form={app.close} variant="danger" label="End app sessions" /></ActionMenu>}
      </header>
      {!open && app.work.lines.map(line => <div key={line}>{line}</div>)}
      <ItemList>{c.works.map(w => {
        const proof = native?.works.find(x => x.id === w.id && x.generation === w.generation);
        return <ListRow key={w.id} title={w.label} status={<StatePill status={w.status} label={w.state_label} />}
          meta={<>
            <div>{w.reason}{w.progress && ` · ${w.progress}`} · In control: {holds(w.target_auth.control_owner)}</div>
            {proof && <div>Native API · {proof.state_label} · {proof.reason}</div>}
          </>}
          action={!single && (c.works.length > 1 || c.next_action !== w.next_action) &&
            (w.next_action === "Sign in" || w.next_action === "Open trusted viewer" ||
              (app.desktop && w.status === "action_required")) ? action(w, w) : watch(w, w)} />;
      })}</ItemList>
      {app.desktop && c.works.some(w => w.status === "connected") &&
        <a href="/native-login/member/portal/sessions">Manage desktop sessions</a>}
    </section>
    {app.desktop ? <DesktopRegistration id={app.key.replace(/^desktop-/, "")} name={app.name} /> : <Registration app={app} />}
  </DetailPanel>;
}

function selection() {
  return new URLSearchParams(location.search).get("app") ?? location.hash.slice(1).replace(/^site-/, "");
}
export function Applications({ cards, viewers, pending, empty }: {
  cards: Entry[];
  viewers: Map<string, string>;
  pending: HTMLElement | null;
  empty: string;
}) {
  const [key, setKey] = useState(selection);
  // The page that allows a network leads back to the desktop that is being registered.
  const [adding, setAdding] = useState<boolean | "desktop">(() => { const asked = new URLSearchParams(location.search).get("add"); return asked === "desktop" ? asked : asked === "application"; });
  useEffect(() => {
    const sync = () => { setKey(selection()); setAdding(false); };
    window.addEventListener("popstate", sync);
    window.addEventListener("hashchange", sync);
    return () => {
      window.removeEventListener("popstate", sync);
      window.removeEventListener("hashchange", sync);
    };
  }, []);
  const apps = cards.filter((c) => c.id && c.sections[1]?.connection).map(application);
  const kinds = cards.find((c) => c.title === "Register applications")?.sections.map((section) => section.title) ?? [];
  const trusted = cards.find((c) => c.id === "pending-logins");
  const selected = apps.find((app) => app.key === key);
  const active =
    selected ??
    apps.find((app) => app.connection.works.some(w => w.next_action === "Open trusted viewer")) ??
    apps.find((app) => app.connection.status === "action_required" && !app.desktop) ??
    apps.find((app) => app.connection.status === "expired") ??
    apps[0];
  function focus(place: string) {
    requestAnimationFrame(() => document.querySelector<HTMLElement>(place)?.focus());
  }
  function navigate(event: MouseEvent<HTMLAnchorElement>) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button) return;
    event.preventDefault();
    history.pushState(null, "", event.currentTarget.href);
    setKey(selection());
    setAdding(false);
    focus(selection() ? ".reach-detail" : ".reach-master");
  }
  const add = <Button onClick={() => { setAdding(true); focus(".reach-detail"); }}>Add application</Button>;
  let detail: ReactNode = null;
  if (adding) detail = <AddApplication kinds={kinds} first={adding === "desktop" ? "rdp" : undefined} cancel={() => { setAdding(false); focus(".reach-master"); }} />;
  else if (active) detail = <Detail key={active.id} app={active} viewers={viewers} />;
  return (
    <>
      <div className="reach-split" data-selected={!!selected || !!adding}>
        <div className="reach-master" tabIndex={-1}>
          <Card>
            <div className="reach-stack">
              <div className="reach-line">
                <h2>Your applications</h2>
                {kinds.length > 0 && apps.length > 0 && add}
              </div>
              {!apps.length && (kinds.length ? (
                <div className="reach-stack reach-empty">
                  <strong>No registered applications.</strong>
                  <p>Register what you sign in to and use often: a web application, a Stellar Cyber DP with your account, or a Remote Desktop you were given. Your AI client can open public pages without this.</p>
                  <div>{add}</div>
                </div>
              ) : <div>{empty}</div>)}
              <ItemList>
                {apps.map((app) => (
                  <ListRow
                    key={app.id}
                    id={app.id}
                    meta={apps.some(other => other !== app && other.name === app.name) ? app.kind + " · " + app.id.slice(-8) : app.kind}
                    title={
                      <a href={"?app=" + encodeURIComponent(app.key)} onClick={navigate} aria-current={!adding && active === app ? "true" : undefined}>
                        {app.name}
                      </a>
                    }
                    status={
                      <div className="reach-stack reach-states">
                        <span data-auth={app.authentication.auth}>
                          {app.native && "Browser · "}<StatePill status={app.connection.status} label={app.connection.label} />
                        </span>
                        {app.native && <span>Native API · <StatePill status={app.native.status} label={app.native.label} /></span>}
                      </div>
                    }
                  />
                ))}
              </ItemList>
            </div>
          </Card>
        </div>
        {detail && (
          <div className="reach-detail reach-stack" tabIndex={-1}>
            <a href={location.pathname} onClick={navigate} className="reach-back">Back to applications</a>
            {detail}
          </div>
        )}
      </div>
      {trusted && (
        <div id={pending ? undefined : trusted.id}>
          <PageSection title={trusted.title}><Card>
            {pending && <div ref={(node) => { if (node) node.append(pending); }} />}
            {trusted.sections.map((section) => <Section key={section.title} data={section} />)}
          </Card></PageSection>
        </div>
      )}
    </>
  );
}
