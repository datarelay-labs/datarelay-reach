import { useEffect, useState, type ReactNode, type MouseEvent } from "react";
import { Button, Card } from "@datarelay-labs/foundation";
import type { Connection, ConnectionState, Block, DesktopSession, Post } from "../model";
import { write } from "../admin/api";
import { submitted, Text, Told, useWork, type Said } from "../admin/parts";
import { ActionMenu, DetailPanel, HeaderAction, ItemList, KeyValueList, ListRow, StatePill } from "../ui";
import { Form } from "../ui/forms";
import { lastRequest, useNow } from "../ui/work";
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
    /** What the person calls the AI client of each Work. */
    clients: new Map((authentication.connection!.works ?? []).flatMap((w) => w.client ? [[w.id, w.client] as const] : [])),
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
  Restored: "Opened with the saved sign-in", "Not applicable": "None", Unknown: "None that can be used",
};
const confirmed = (state: ConnectionState) => state.target_auth.save_phase === "Not applicable" ? "Nothing to confirm"
  : state.target_auth.evidence;
const holds = (owner: string) => (/^(no one|none)$/i.test(owner) ? "Nobody" : /^human/i.test(owner) ? "You" : /^ai/i.test(owner) ? "Your AI client" : owner);
/** What goes on in one Work, in one line: who has the page or the desktop, and what is waited for. */
function doing(w: Connection["works"][number], desktop: boolean, now: number) {
  if (["action_required", "expired", "unavailable"].includes(w.status)) return w.progress ? `${w.reason} · ${w.progress}` : w.reason;
  if (/^human/i.test(w.target_auth.control_owner)) return "You have control";
  return lastRequest(w.last_used_ms, now) ?? (desktop ? "Your AI client uses the desktop" : "Your AI client uses the page");
}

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
  return (
    <section className="reach-stack">
      <header className="reach-line"><h3>Manage</h3>
        {(app.disconnect || app.remove) && <ActionMenu label={app.name}>
          {app.disconnect && app.connection.target_auth.save_phase !== "Not applicable" && <Form form={app.disconnect} variant="danger" />}
          {app.remove && <Form form={app.remove} variant="danger" label="Delete application" />}
        </ActionMenu>}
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
      ) : app.editable && (
        <div className="reach-actions">
          <Button variant="secondary" disabled={busy} onClick={() => setEditing(true)}>Change name or address</Button>
          <Button variant="secondary" disabled={busy} onClick={() => void test()}>Test the address</Button>
        </div>
      )}
    </section>
  );
}

/** Signing in to a desktop needs a Work, because the desktop belongs to the job that uses it. The person says which one. */
function DesktopSignIn({ app, started, further }: { app: App; started: () => void; /** It is open in a Work already: this is for another one. */ further?: boolean }) {
  const places = app.registration.forms ?? [];
  if (!places.length) return <div><a href="/native-login/member/portal/clients#connect">Connect an AI client first</a></div>;
  const label = further ? "Sign in for another Work" : "Sign in", variant = further ? "secondary" : "primary";
  if (places.length === 1) return <Form form={places[0]} label={label} variant={variant} newTab onSubmit={started} />;
  return (
    <details className="reach-choices">
      <summary className={"dr-button dr-button--" + variant}>{label}</summary>
      <div className="reach-stack">
        <p>Choose the Work the desktop is for. Only that Work can use it.</p>
        {places.map((form) => <Form key={form.submit.label} form={form} variant="secondary" newTab onSubmit={started} />)}
      </div>
    </details>
  );
}

function Detail({ app, viewers }: { app: App; viewers: Map<string, string> }) {
  const now = useNow();
  const { connection: c, native } = app;
  const [started, setStarted] = useState(false);
  useRefreshOnReturn(started || !!c.progress || (!app.desktop && c.status === "action_required") || c.works.some(w => !!w.progress || w.next_action === "Open trusted viewer"));
  const logins = desktopLogins(app);
  const a = c.target_auth;
  const begin = () => setStarted(true);
  const viewer = (work?: Connection["works"][number]) => viewers.get(app.key + (work ? ":" + work.id : ""));
  function look(work: Connection["works"][number] | undefined, label: string, main = false) {
    const url = viewer(work);
    return url && <Button type="button" variant={main ? "primary" : "secondary"} aria-label={work ? `${label} in ${work.label}` : undefined}
      onClick={() => { if (main) begin(); window.open(url, "_blank", "noopener"); }}>{label}</Button>;
  }
  function desktopLogin(work: Connection["works"][number], main: boolean) {
    const session = app.authentication.sessions?.find(s => s.work_id === work.id && s.login_generation === work.generation && waiting(s));
    const post = session && logins.get(JSON.stringify([work.id, work.generation]));
    return post && <Form form={post} variant={main ? "primary" : "secondary"} newTab note={c.impacts.login} onSubmit={begin} />;
  }
  const open = c.works.length;
  const alone = open === 1 ? c.works[0] : undefined;
  // The person has the page, or was asked for something on it: that comes first.
  const mine = c.next_action === "Open trusted viewer" && look(undefined, "Open trusted viewer", true);
  const calm = c.status === "connected" || c.status === "ready";
  const own = ["Sign in", "Sign in again", "Choose a Work to sign in", "Refresh", "Check status", "Open trusted viewer", "Connect an AI client"];
  const trouble = native && (native.status === "expired" || (native.status === "unavailable" && !["Off", "Not set up"].includes(native.label)));
  return <DetailPanel>
    <header className="reach-stack">
      <div className="reach-line"><h2>{app.name}</h2><StatePill status={c.status} label={c.label} /></div>
      <div>{c.reason}{c.progress && ` · ${c.progress}`}</div>
      {!own.includes(c.next_action) && <strong>{c.next_action}</strong>}
      {trouble && <div>Native API · {native.label}. {native.reason}</div>}
      <div className="reach-actions">
        {mine}
        {!app.desktop && app.login && <Form form={app.login} newTab variant={mine || calm ? "secondary" : "primary"} onSubmit={begin} />}
        {app.desktop && (alone ? desktopLogin(alone, true) : !open && c.status !== "unavailable" && <DesktopSignIn app={app} started={begin} />)}
        {!mine && !open && look(undefined, "Watch AI")}
        {c.status === "unavailable" && <Button type="button" variant="secondary" onClick={() => location.reload()}>Refresh</Button>}
      </div>
      <div className="reach-meta">You can also ask your AI client to sign in: it gives you a link to this same page of Reach.</div>
    </header>
    <section className="reach-stack" id="connection-works" tabIndex={-1}>
      <header className="reach-line"><h3>Work</h3>
        {app.close && open > 0 && <ActionMenu label="Work"><Form form={app.close} variant="danger" label="End app sessions" /></ActionMenu>}
      </header>
      {!open && <div>Nothing is open now. When your AI client opens this application, Watch AI appears here.</div>}
      <ItemList>{c.works.map(w => {
        const asked = w.next_action === "Open trusted viewer";
        const says = doing(w, app.desktop, now);
        return <ListRow key={w.id} title={w.label} status={<StatePill status={w.status} label={w.state_label} />}
          meta={<div>{app.clients.get(w.id) && <strong>{app.clients.get(w.id)} · </strong>}{says}</div>}
          action={(app.desktop && !alone && desktopLogin(w, false)) || look(w, asked ? "Open trusted viewer" : "Watch AI", asked && !mine)} />;
      })}</ItemList>
      {app.desktop && open > 0 && (app.registration.forms?.length ?? 0) > 0 && <DesktopSignIn app={app} started={begin} further />}
      {app.desktop && c.works.some(w => w.status === "connected") &&
        <a href="/native-login/member/portal/sessions">Manage desktop sessions</a>}
    </section>
    {app.desktop ? <DesktopRegistration id={app.key.replace(/^desktop-/, "")} name={app.name} /> : <Registration app={app} />}
    <details>
      <summary>Details</summary>
      <KeyValueList rows={[
        ["Type", app.kind],
        ...(app.desktop ? [] : [["Address", c.registration.reference] as [string, string]]),
        ...(app.registration.account ? [["DP account", `${app.registration.account} (as entered; the DP decides who signed in)`] as [string, string]] : []),
        ...(app.desktop ? [] : [["Saved sign-in", saved[a.save_phase] ?? a.save_phase] as [string, string], ["Confirmed by the application", confirmed(c)] as [string, string]]),
        ["Open now", open ? `In ${open === 1 ? c.works[0].label : `${open} Works`}` : "No"],
        ["In control", open || holds(a.control_owner) !== "Nobody" ? holds(a.control_owner) : "Nobody, because nothing is open"],
        ...(native ? [["Native API", `${native.label} · ${native.reason}`] as [string, string], ["Changes by Native API", native.impacts.writes ?? "Unknown"] as [string, string]] : []),
        ["AI clients", c.ai_access],
      ]} />
      {native?.works.map(w => <div key={w.id} className="reach-meta">Native API in {w.label} · {w.state_label} · {w.reason}</div>)}
      <div className="reach-meta">Your sign-in to Reach, the connection of an AI client and the sign-in to this application are three separate things. <a href="/native-login/member/portal/clients">AI clients</a></div>
    </details>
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
  const add = <Button type="button" onClick={() => { setAdding(true); focus(".reach-detail"); }}>Add application</Button>;
  let detail: ReactNode = null;
  if (adding) detail = <AddApplication kinds={kinds} first={adding === "desktop" ? "rdp" : undefined} cancel={() => { setAdding(false); focus(".reach-master"); }} />;
  else if (active) detail = <Detail key={active.id} app={active} viewers={viewers} />;
  return (
    <>
      {kinds.length > 0 && apps.length > 0 && <HeaderAction>{add}</HeaderAction>}
      <div className="reach-split" data-selected={!!selected || !!adding}>
        <div className="reach-master" tabIndex={-1}>
          <Card>
            <div className="reach-stack">
              <h2>Your applications</h2>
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
                      <span data-auth={app.authentication.auth}>
                        <StatePill status={app.connection.status} label={app.connection.label} />
                      </span>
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
      {pending && <div className="reach-pending" ref={(node) => { if (node) node.append(pending); }} />}
    </>
  );
}
