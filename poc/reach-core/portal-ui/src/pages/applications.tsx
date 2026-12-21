import { localDateTime } from "../ui/work";
import { authReason, desktopControl, desktopSignIn, needsSignIn } from "../ui/status";
import { useEffect, useState, type ReactNode, type MouseEvent } from "react";
import { Button, Card } from "@datarelay-labs/foundation";
import type { Connection, ConnectionState, Block, DesktopSession, Post } from "../model";
import {
  ActionMenu,
  DetailPanel,
  ItemList,
  KeyValueList,
  ListRow,
  PageSection,
  StatusPill,
} from "../ui";
import { Form, Section } from "../ui/forms";

type Entry = { id?: string; title: string; sections: Block[] };
function application(card: Entry) {
  const [registration, authentication, work] = card.sections;
  const desktop = registration.kind === "Desktop target" || !card.id;
  const id = card.id ?? "desktop-" + card.title;
  const key = id.replace(/^site-/, "");
  const op = (block: Block, action: string) =>
    block.forms?.find((form) =>
      form.fields.some(
        (field) => field.name === "action" && field.value === action,
      ),
    );
  const update = op(registration, "update");
  const origin = update?.inputs?.find(
    (input) => input.name === "origin",
  )?.value;
  return {
    id,
    key,
    desktop,
    origin,
    registration,
    authentication,
    work,
    update,
    name: desktop ? card.title.replace(/^IronRDP · /, "") : card.title,
    kind:
      registration.kind ??
      (desktop ? "Desktop target" : registration.lines[0]?.split(" · ")[0]),
    state: authentication.auth,
    test: op(registration, "test"),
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
function waiting(session: DesktopSession) {
  return session.state === "none" || session.state === "disconnected";
}

function desktopStatus(sessions?: DesktopSession[]) {
  if (!sessions) return "Unavailable";
  if (!sessions.length) return "Disconnected";
  const states = new Set(sessions.map((session) => {
    if (waiting(session)) return "Waiting for sign-in";
    if (["active", "connected"].includes(session.state)) return "Connected";
    return desktopSignIn(session.state);
  }));
  return [...states].join(" · ");
}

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

function DesktopDetail({ app }: { app: App }) {
  const [started, setStarted] = useState(false);
  useRefreshOnReturn(started);
  const { sessions } = app.authentication;
  const works = new Map(sessions?.map((row) => [row.work_id, row]));
  const logins = desktopLogins(app);
  const names = new Map<string, number>();
  const starts = new Map<string, number>();
  const startKey = (row: DesktopSession) => JSON.stringify([row.work_label, row.created_ms]);
  for (const row of works.values()) {
    names.set(row.work_label, (names.get(row.work_label) ?? 0) + 1);
    starts.set(startKey(row), (starts.get(startKey(row)) ?? 0) + 1);
  }
  return (
    <DetailPanel>
      <header className="reach-line">
        <h2>{app.name}</h2>
        <StatusPill label={desktopStatus(sessions)} />
      </header>
      <section className="reach-stack">
        {!sessions ? "Status unavailable right now" : !works.size ? "연결된 세션 없음" :
          [...works.values()].map((row) => {
            const { work_label, work_id, created_ms, control, login_generation } = row;
            const login = waiting(row) && login_generation
              ? logins.get(JSON.stringify([work_id, login_generation])) : undefined;
            let name = work_label;
            if (names.get(work_label)! > 1) {
              name += " · started " + localDateTime(created_ms);
              if (created_ms % 1000) name += "." + String(created_ms % 1000).padStart(3, "0");
              if (starts.get(startKey(row))! > 1) name += " · " + work_id.slice(-6);
            }
            return (
              <div className="reach-line" key={work_id}>
                <span>{name}</span>
                {login && <Form form={login} label="Sign in" newTab onSubmit={() => setStarted(true)} />}
                {!waiting(row) && (control === "human" || control === "ai") &&
                  <span>{desktopControl(control)}</span>}
              </div>
            );
          })}
      </section>
    </DetailPanel>
  );
}

function Detail({ app }: { app: App }) {
  const {
    name,
    kind,
    state,
    origin,
    registration,
    authentication,
    work,
    login,
  } = app;
  const [started, setStarted] = useState(false);
  useRefreshOnReturn(started || state === "login_required");
  const primary = !!state && (needsSignIn(state) || state === "none" || state === "saved");
  const reason = state && authReason(state);
  const rows: [string, string][] = [
    ["Kind", kind],
    ["Alias", name],
  ];
  if (origin) rows.push(["Origin", origin]);
  if (registration.engines) rows.push(["Engines", registration.engines]);
  return (
    <DetailPanel>
      <header className="reach-stack">
        <div className="reach-line">
          <h2>{name}</h2>
          <StatusPill state={state} />
        </div>
        {reason && <div>{reason}</div>}
        {state === "login_required" && authentication.links?.map((link) => (
          <a key={link.path} href={link.path === "/native-login/member/#pending-logins" ? "#pending-logins" : link.path}>
            {link.label}
          </a>
        ))}
        {origin && <div className="reach-meta">{origin}</div>}
        {registration.account && <div>Requested account {registration.account} (not verified)</div>}
        {login && <Form form={login} variant={primary ? "primary" : "secondary"}
          newTab onSubmit={() => setStarted(true)}
          label={state === "expired" ? "Sign in again" : primary ? "Start sign-in" : "Open trusted viewer"} />}
      </header>
      <section className="reach-stack">
        <header className="reach-line">
          <h3>Registration</h3>
          {(app.update || app.remove) && (
            <ActionMenu label="Registration">
              {app.update && <Form form={app.update} variant="secondary" />}
              {app.remove && <Form form={app.remove} variant="danger" label="Delete application" />}
            </ActionMenu>
          )}
        </header>
        <KeyValueList rows={rows} />
        {registration.account && <div>Requested DP account {registration.account} (not verified)</div>}
        {registration.lines
          .slice(registration.account ? 2 : registration.engines ? 1 : 0)
          .map((line) => (
            <div key={line}>{line}</div>
          ))}
        {app.test && <Form form={app.test} variant="secondary" />}
      </section>
      <section className="reach-stack">
        <header className="reach-line">
          <h3>Authentication</h3>
          {app.disconnect && <ActionMenu label="Authentication">
            <Form form={app.disconnect} variant="danger"
              note="Disconnecting forgets the saved sign-in and keeps the registration." />
          </ActionMenu>}
        </header>
        {reason && <div>{reason}</div>}
      </section>
      <section className="reach-stack">
        <header className="reach-line">
          <h3>Work</h3>
          {app.close && <ActionMenu label="Work">
            <Form form={app.close} variant="danger" />
          </ActionMenu>}
        </header>
        {work.lines.map((line) => (
          <div key={line}>{line}</div>
        ))}
      </section>
    </DetailPanel>
  );
}

const labels = {
  action_required: "Action required", connected: "Connected",
  expired: "Expired", unavailable: "Unavailable",
};
const steps = ["Start connection", "Authenticate", "Check status", "Reconnect or Disconnect"];
function ConnectionHeader({ state, action }: { state: ConnectionState; action: ReactNode }) {
  const current = state.progress === "Link issued" || state.progress === "Form open" ? 1 :
    state.next_action === "Sign in again" ? 3 :
    state.progress || state.status === "unavailable" ? 2 :
    state.status === "connected" ? 3 :
    ["Start sign-in", "Sign in", "Ask your AI client to open Work"].includes(state.next_action) ? 0 : 1;
  return <>
    <div className="reach-line"><StatusPill label={labels[state.status]} />{state.progress}</div>
    <div>{state.reason}</div>
    {action}
    <strong>Connection</strong>
    <ol aria-label="Connection" className="reach-line reach-steps">
      {steps.map((step,i) => <li key={step} aria-current={i === current ? "step" : undefined}>
        {i === current ? <strong>{step} (current)</strong> : step}
      </li>)}
    </ol>
  </>;
}

function ConnectionDetail({ app, connection: c, viewers }: {
  app: App; connection: Connection; viewers: Map<string,string>;
}) {
  const [started, setStarted] = useState(false);
  useRefreshOnReturn(started || !!c.progress || c.works.some(w => !!w.progress || w.next_action === "Open trusted viewer"));
  const logins = desktopLogins(app);
  const native = app.work.connection;
  const a = c.target_auth;
  function action(state: ConnectionState, work?: Connection["works"][number]) {
    const label = state.next_action;
    if (label === "Refresh" || label === "Check status")
      return <Button type="button" onClick={() => location.reload()}>{label}</Button>;
    if (label === "Open trusted viewer") {
      const url = viewers.get(app.key + (work ? ":" + work.id : ""));
      return url ? <Button type="button" onClick={() => { setStarted(true); window.open(url, "_blank", "noopener"); }}>{label}</Button>
        : <Button type="button" onClick={() => location.reload()}>Refresh</Button>;
    }
    if (label === "Choose a Work to sign in")
      return <Button type="button" onClick={() => document.getElementById("connection-works")?.focus()}>{label}</Button>;
    if (label === "Sign in" && work) {
      const session = app.authentication.sessions?.find(s =>
        s.work_id === work.id && s.login_generation === work.generation && waiting(s));
      const post = session && logins.get(JSON.stringify([work.id, work.generation]));
      return post ? <Form form={post} newTab note={c.impacts.login} onSubmit={() => setStarted(true)} /> : "Refresh to check this Work";
    }
    if (!work && app.login && !app.desktop && ["Start sign-in","Sign in again"].includes(label))
      return <Form form={app.login} newTab label={label} onSubmit={() => setStarted(true)} />;
    return <strong>{label}</strong>;
  }
  const single = c.kind === "rdp" && c.works.length === 1 && c.next_action === "Sign in";
  return <DetailPanel>
    <header className="reach-stack">
      <h2>{app.name}</h2>
      <ConnectionHeader state={c} action={action(c, single ? c.works[0] : undefined)} />
    </header>
    <section className="reach-stack">
      <header className="reach-line"><h3>Registration</h3>
        {(app.update || app.remove) && <ActionMenu label="Registration">
          {app.update && <Form form={app.update} variant="secondary" />}
          {app.remove && <Form form={app.remove} variant="danger" label="Delete application" />}
        </ActionMenu>}
      </header>
      <KeyValueList rows={[["Kind", app.kind], ["Alias", c.registration.alias],
        [app.desktop ? "Target" : "Origin", c.registration.reference]]} />
      {app.registration.account && <div>Requested DP account {app.registration.account} (identity not confirmed)</div>}
      {app.test && <Form form={app.test} variant="secondary" />}
    </section>
    <section className="reach-stack">
      <header className="reach-line"><h3>Target sign-in</h3>
        {app.disconnect && <ActionMenu label="Target sign-in">
          <Form form={app.disconnect} variant="danger" />
        </ActionMenu>}
      </header>
      <p>{app.desktop ? "Use the approved credential page for Windows NLA." :
        "Check the Reach logo and target origin in the trusted viewer. Sign in on the site using its SSO or MFA, then return control."}</p>
      <KeyValueList rows={[["Evidence",a.evidence],["Save phase",a.save_phase],["Control owner",a.control_owner],["Scope",a.scope]]} />
      {native && <div className="reach-stack">
        <h4>Native API · {native.target_auth.scope}</h4>
        <ConnectionHeader state={native} action={action(native)} />
        <div>Browser control does not confirm provider sign-in, the build or the tenant.</div>
      </div>}
    </section>
    <section className="reach-stack">
      <h3>AI client access</h3>
      <div>{c.ai_access} · <a href="/native-login/member/portal/clients">AI clients</a></div>
      <div>Reach login and AI client grants are separate from target sign-in.</div>
    </section>
    <section className="reach-stack" id="connection-works" tabIndex={-1}>
      <header className="reach-line"><h3>Work</h3>
        {app.close && <ActionMenu label="Work"><Form form={app.close} variant="danger" label="End app sessions" /></ActionMenu>}
      </header>
      {!c.works.length && app.work.lines.map(line => <div key={line}>{line}</div>)}
      <ItemList>{c.works.map(w => {
        const proof = native?.works.find(x => x.id === w.id && x.generation === w.generation);
        return <ListRow key={w.id} title={w.label} status={<StatusPill label={labels[w.status]} />}
          meta={<>
            <div>{w.reason} {w.progress} · Control owner {w.target_auth.control_owner}</div>
            {!app.desktop && <div>Save phase · {w.target_auth.save_phase}</div>}
            {w.target_auth.evidence !== w.reason && <div>{w.target_auth.evidence}</div>}
            {proof && <div>Native API · {labels[proof.status]} · {proof.reason}
              {proof.status !== "connected" && <> · {proof.next_action}</>}</div>}
          </>}
          action={!single && (c.works.length > 1 || c.next_action !== w.next_action) &&
            (w.next_action === "Sign in" || w.next_action === "Open trusted viewer" ||
              (app.desktop && w.status === "action_required")) && action(w,w)} />;
      })}</ItemList>
      {app.desktop && c.works.some(w => w.status === "connected") &&
        <a href="/native-login/member/portal/sessions">Manage desktop sessions</a>}
    </section>
  </DetailPanel>;
}

function selection() {
  return (
    new URLSearchParams(location.search).get("app") ??
    location.hash.slice(1).replace(/^site-/, "")
  );
}
export function Applications({
  cards,
  viewers,
  pending,
  empty,
}: {
  cards: Entry[];
  viewers: Map<string,string>;
  pending: HTMLElement | null;
  empty: string;
}) {
  const [key, setKey] = useState(selection);
  useEffect(() => {
    const sync = () => setKey(selection());
    window.addEventListener("popstate", sync);
    window.addEventListener("hashchange", sync);
    return () => {
      window.removeEventListener("popstate", sync);
      window.removeEventListener("hashchange", sync);
    };
  }, []);
  const apps = cards
    .filter(
      (c) =>
        c.sections[0]?.title === "Registration" &&
        c.sections[1]?.title === "Authentication" &&
        c.sections[2]?.title === "Work",
    )
    .map(application);
  const add = cards.find((c) => c.title === "Register applications");
  const trusted = cards.find((c) => c.id === "pending-logins");
  const selected = apps.find((app) => app.key === key);
  const active =
    selected ??
    apps.find((app) => app.authentication.connection?.works.some(w => w.next_action === "Open trusted viewer")) ??
    apps.find((app) => app.state === "login_required") ??
    apps.find((app) => app.state && ["none", "expired", "saved"].includes(app.state)) ??
    apps[0];
  function navigate(event: MouseEvent<HTMLAnchorElement>) {
    if (
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey ||
      event.button
    )
      return;
    event.preventDefault();
    history.pushState(null, "", event.currentTarget.href);
    setKey(selection());
    requestAnimationFrame(() => {
      const target = document.querySelector<HTMLElement>(
        selection() ? ".reach-detail" : ".reach-master",
      );
      target?.focus();
    });
  }
  return (
    <>
      <div className="reach-split" data-selected={!!selected}>
        <div className="reach-master" tabIndex={-1}>
          <Card>
            <div className="reach-stack">
              {add && (
                <details>
                  <summary>Add application</summary>
                  <div className="reach-stack">
                    {add.sections.map((section) => (
                      <Section key={section.title} data={section} />
                    ))}
                  </div>
                </details>
              )}
              {!apps.length && (
                <div>{add ? "No registered applications." : empty}</div>
              )}
              <ItemList>
                {apps.map((app) => (
                  <ListRow
                    key={app.id}
                    id={app.id}
                    meta={apps.some(other => other !== app && other.name === app.name) ? app.kind + " · " + app.id.slice(-8) : app.kind}
                    title={
                      <a
                        href={"?app=" + encodeURIComponent(app.key)}
                        onClick={navigate}
                        aria-current={active === app ? "true" : undefined}
                      >
                        {app.name}
                      </a>
                    }
                    status={
                      <div className="reach-stack">
                        <span data-auth={app.authentication.auth}>
                          {app.work.connection && "Browser · "}
                          {app.authentication.connection
                            ? <StatusPill label={labels[app.authentication.connection.status]} />
                            : <StatusPill state={app.state} />}
                        </span>
                        {app.work.connection && <span>
                          Native API · <StatusPill label={labels[app.work.connection.status]} />
                          {app.work.connection.status === "connected" && <> · {app.work.connection.target_auth.scope}</>}
                        </span>}
                      </div>
                    }
                  />
                ))}
              </ItemList>
            </div>
          </Card>
        </div>
        {active && (
          <div className="reach-detail reach-stack" tabIndex={-1}>
            <a
              href={location.pathname}
              onClick={navigate}
              className="reach-back"
            >
              Back to applications
            </a>
            {active.authentication.connection
              ? <ConnectionDetail key={active.id} app={active} connection={active.authentication.connection} viewers={viewers} />
              : active.desktop
              ? <DesktopDetail key={active.id} app={active} />
              : <Detail key={active.id} app={active} />}
          </div>
        )}
      </div>
      {trusted && (
        <div id={pending ? undefined : trusted.id}>
          <PageSection title={trusted.title}><Card>
            {pending && (
              <div
                ref={(node) => {
                  if (node) node.append(pending);
                }}
              />
            )}
            {trusted.sections.map((section) => (
              <Section key={section.title} data={section} />
            ))}
          </Card></PageSection>
        </div>
      )}
    </>
  );
}
