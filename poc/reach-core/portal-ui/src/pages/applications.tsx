import { localDateTime } from "../ui/work";
import { authReason, desktopControl, desktopSignIn, needsSignIn } from "../ui/status";
import { useEffect, useState, type MouseEvent } from "react";
import { Card } from "@datarelay-labs/foundation";
import type { Block, DesktopSession, Post } from "../model";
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
          label={state === "expired" ? "Sign in again" : primary ? "Start sign-in" : "Redo sign-in"} />}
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

function selection() {
  return (
    new URLSearchParams(location.search).get("app") ??
    location.hash.slice(1).replace(/^site-/, "")
  );
}
export function Applications({
  cards,
  pending,
  empty,
}: {
  cards: Entry[];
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
                    meta={app.kind}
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
                      <span data-auth={app.authentication.auth}>
                        <StatusPill state={app.state} />
                      </span>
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
            {active.desktop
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
