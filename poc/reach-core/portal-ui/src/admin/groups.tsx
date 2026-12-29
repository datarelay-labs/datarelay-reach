import { useState } from "react";
import { Button, StatusBadge } from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Panel, submitted, Sure, Text, Told, useArea, useWork, type Said } from "./parts";
import { clock } from "./time";

const HERE = "/native-login/member/portal/administration/groups";
export const groupPath = (name: string) => `${HERE}?group=${encodeURIComponent(name)}`;
export const userPath = (name: string) => `/native-login/member/portal/administration/users?user=${encodeURIComponent(name)}`;

type List = { canManageGroups: boolean; groups: { name: string; people: number }[] };
type Work = {
  id: string; label: string; generation: string; client?: string | null; started: string; lastUsed: string;
  browsers: { application: string; control: string }[]; desktops: { desktop: string; state: string }[];
};
type Person = {
  id: string; role: string; status: "active" | "disabled"; lastSignIn: string | null;
  capabilities: { ref: string; label: string; allowed: boolean; why: string | null }[];
  desktops: string[];
  /** Null when the list could not be read just now. */
  applications: { id: string; name: string; address: string; kind: string; works: string[] }[] | null;
  works: Work[];
  clients: { id: string; label: string; host: string | null; connected: string | null; lastUsed: string | null }[];
};
type Detail = {
  canManageGroups: boolean; name: string; created: string;
  capabilities: { ref: string; label: string; description: string; on: boolean }[];
  people: Person[];
  history: { time: string; text: string; result: string }[];
};
type Done = { changed: true; warning?: string };

const count = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const told = (done: Done, text: string): Said => (done.warning ? { tone: "warning", text: done.warning } : { tone: "success", text });

export function Groups({ admin }: { admin: Admin }) {
  const group = new URLSearchParams(location.search).get("group");
  // Whoever administers one group has nothing to choose.
  const only = admin.authority === "team" ? admin.team : undefined;
  const name = group ?? only;
  return name ? <Group name={name} timezone={admin.timezone} back={!only} /> : <All />;
}

function All() {
  const { state, error, load } = useArea<List>("groups");
  const { busy, said, work } = useWork();
  const [name, setName] = useState("");
  const change = (action: "create" | "delete", group: string) => work(async () => {
    // What counts is the list as it is now, not as it was when the page was opened.
    const { revision } = await read<{ revision: string }>("users");
    await write(`groups/${action}`, { name: group, expectedRevision: revision });
    if (action === "create") setName("");
    await load();
    return { tone: "success", text: action === "create" ? `The group ${group} exists now. Add its people under User Management.` : `The group ${group} was deleted.` };
  });
  return (
    <>
      <Told said={said} />
      {error && <p role="alert">{error}</p>}
      {state?.canManageGroups && (
        <Panel title="New group" intro="People in one group are managed together. Each keeps their own applications, sign-ins and files.">
          <form className="reach-actions" onSubmit={submitted(() => void change("create", name.trim()))}>
            <Text label="Name" value={name} set={setName} maxLength={64} required disabled={busy} />
            <Button type="submit" disabled={busy || !name.trim()}>Create group</Button>
          </form>
        </Panel>
      )}
      {state && (
        <Panel title="Groups">
          <ul className="reach-list">
            {state.groups.map((group) => (
              <li key={group.name} className="reach-line">
                <div className="reach-grow">
                  <div className="reach-label"><a href={groupPath(group.name)}>{group.name}</a></div>
                  <div className="reach-meta">{count(group.people, "user")}</div>
                </div>
                {state.canManageGroups && (group.people === 0
                  ? <Sure label="Delete group" question={`Delete the group ${group.name}?`} disabled={busy} run={() => void change("delete", group.name)} />
                  : <span className="reach-meta">Can be deleted when nobody is in it</span>)}
              </li>
            ))}
          </ul>
          {!state.groups.length && <p>There is no group yet.</p>}
        </Panel>
      )}
    </>
  );
}

function Group({ name, timezone, back }: { name: string; timezone?: string; back: boolean }) {
  const { state, error, load } = useArea<Detail>(`groups?group=${encodeURIComponent(name)}`);
  const { busy, said, work } = useWork();
  const time = clock(timezone);
  const change = (path: string, body: object, text: string) => work(async () => {
    const done = await write<Done>(path, { group: name, ...body });
    await load();
    return told(done, text);
  });
  return (
    <>
      {back && <nav aria-label="Groups"><a href={HERE}>← All groups</a></nav>}
      <Told said={said} />
      {error && <p role="alert">{error}</p>}
      {state && (
        <>
          <Panel title={`Group ${state.name}`} intro={`${count(state.people.length, "user")} · created ${time(state.created)}`}>
            <h3>What this group may use</h3>
            <p className="reach-meta">A user needs a function to be on here and in their own account. Which desktops RDP may reach is chosen for each user.</p>
            <ul className="reach-list">
              {state.capabilities.map((it) => (
                <li key={it.ref} className="reach-line">
                  <div className="reach-grow">
                    <div className="reach-label">{it.label}</div>
                    <div className="reach-meta">{it.description}</div>
                  </div>
                  <StatusBadge tone={it.on ? "success" : "neutral"}>{it.on ? "On" : "Off"}</StatusBadge>
                  {it.on
                    ? <Sure label={`Turn ${it.label} off`} disabled={busy} question={`What users of ${state.name} have open with ${it.label} closes now.`}
                        run={() => void change("groups/capability", { capability: it.ref, on: false }, `${it.label} is off for ${state.name}.`)} />
                    : <Button variant="secondary" disabled={busy}
                        onClick={() => void change("groups/capability", { capability: it.ref, on: true }, `${it.label} is on for ${state.name}.`)}>{`Turn ${it.label} on`}</Button>}
                </li>
              ))}
            </ul>
          </Panel>
          <Panel title="Users" intro="Everything below belongs to one user. You see that it is there and can end it; you never get their sign-ins, their screens or their files.">
            <div className="reach-actions"><a className="dr-button dr-button--secondary dr-button--md" href={`/native-login/member/portal/administration/users?new=${encodeURIComponent(state.name)}`}>Add user</a></div>
            {!state.people.length && <p>Nobody is in this group yet.</p>}
            {state.people.map((person) => (
              <One key={person.id} person={person} time={time} busy={busy}
                end={(it) => void change("groups/end-work", { person: person.id, work: it.id, generation: it.generation }, `The Work “${it.label}” of ${person.id} has ended.`)}
                disconnect={(it) => void change("groups/disconnect", { person: person.id, connection: it.id }, `${it.label} of ${person.id} is disconnected.`)} />
            ))}
          </Panel>
          <Panel title="History" intro={`What was changed or ended in this group. Times are in ${timezone ?? "UTC"}.`}>
            <ul className="reach-list">
              {state.history.map((it, i) => (
                <li key={i} className="reach-line">
                  <div className="reach-grow"><div>{it.text}</div><div className="reach-meta">{time(it.time)}</div></div>
                  <span className="reach-meta">{it.result}</span>
                </li>
              ))}
            </ul>
            {!state.history.length && <p>Nothing yet.</p>}
            <p><a href="/native-login/member/portal/administration/audit">Full audit</a></p>
          </Panel>
        </>
      )}
    </>
  );
}

function One({ person: p, time, busy, end, disconnect }: {
  person: Person; time: (at: string) => string; busy: boolean; end: (work: Work) => void; disconnect: (client: Person["clients"][number]) => void;
}) {
  return (
    <details className="reach-person" data-person={p.id}>
      <summary>
        <span className="reach-label">{p.id}</span>{" "}
        <span className="reach-meta">{p.role} · {[p.applications ? count(p.applications.length, "application") : "applications not known now", `${p.works.length} open Work`, count(p.clients.length, "AI client")].join(" · ")}</span>{" "}
        {p.status === "disabled" && <StatusBadge tone="warning">Disabled</StatusBadge>}
      </summary>
      <div className="reach-stack">
        <div className="reach-line">
          <span className="reach-meta">Last sign-in {p.lastSignIn ? time(p.lastSignIn) : "not recorded yet"}</span>
          <a href={userPath(p.id)}>Change this user</a>
        </div>
        <section className="reach-stack">
          <h4>May use</h4>
          <ul className="reach-plain">
            {p.capabilities.map((it) => <li key={it.ref}>{it.label}: {it.allowed ? "yes" : `no · ${it.why}`}
              {it.ref === "rdp" && it.allowed && ` · ${p.desktops.length ? p.desktops.join(", ") : "no desktop is chosen for this user yet"}`}</li>)}
          </ul>
        </section>
        <section className="reach-stack">
          <h4>Registered applications</h4>
          {!p.applications ? <p>They cannot be read just now. Look again in a moment.</p> : !p.applications.length && <p>None.</p>}
          <ul className="reach-plain">
            {p.applications?.map((it) => (
              <li key={it.id}><strong>{it.name}</strong> · {it.kind} · {it.address}
                <div className="reach-meta">{it.works.length ? `Open in ${it.works.map((id) => p.works.find((w) => w.id === id)?.label ?? id).join(", ")}` : "Not open in any Work"}</div></li>
            ))}
          </ul>
        </section>
        <section className="reach-stack">
          <h4>Open Work</h4>
          {!p.works.length && <p>None.</p>}
          {p.works.map((it) => (
            <div key={it.id} className="reach-line reach-field">
              <div className="reach-grow">
                <strong>{it.label}</strong>
                <div className="reach-meta">{it.client ? `${it.client} · ` : ""}started {time(it.started)} · last used {time(it.lastUsed)}</div>
                {it.browsers.map((b, i) => <div key={i} className="reach-meta">Browser · {b.application} · {b.control}</div>)}
                {it.desktops.map((d, i) => <div key={i} className="reach-meta">Desktop · {d.desktop} · {d.state}</div>)}
              </div>
              <Sure label="End Work" disabled={busy} question={`The browsers and desktops of “${it.label}” close now. Saved sign-ins and other Work of ${p.id} stay.`} run={() => end(it)} />
            </div>
          ))}
        </section>
        <section className="reach-stack">
          <h4>AI clients</h4>
          <p className="reach-meta">Programs {p.id} allowed to work in their name. They are not users.</p>
          {!p.clients.length && <p>None.</p>}
          {p.clients.map((it) => (
            <div key={it.id} className="reach-line reach-field">
              <div className="reach-grow">
                <strong>{it.label}</strong>
                <div className="reach-meta">{it.host ? `${it.host} · ` : ""}connected {it.connected ? time(it.connected) : "Unknown"} · last used {it.lastUsed ? time(it.lastUsed) : "not yet"}</div>
              </div>
              <Sure label="Disconnect" disabled={busy} question={`${it.label} loses its access and the Work it opened ends. ${p.id} can connect it again.`} run={() => disconnect(it)} />
            </div>
          ))}
        </section>
      </div>
    </details>
  );
}
