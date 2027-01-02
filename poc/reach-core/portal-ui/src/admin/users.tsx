import { useEffect, useRef, useState } from "react";
import { Button, Card, StatusBadge } from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { isStale, Lost, read, write } from "./api";
import { groupPath } from "./groups";
import { Check, Choice, Facts, Field, Panel, submitted, Sure, Text, Told, useWork, type Said } from "./parts";
import { clock } from "./time";

const HERE = "/native-login/member/portal/administration/users";
const DESKTOP = "desktop:";

type Account = {
  id: string; username: string; roleRef: string; status: "active" | "disabled"; mfaRequired: boolean;
  createdAt: string | null; lastSignInAt: string | null; teamRef: string | null; featureRefs: string[]; note: string;
};
export type Directory = {
  revision: string; currentUserId: string; canManageTeams: boolean; accounts: Account[];
  roles: { ref: string; label: string; administrator: boolean }[]; teams: { ref: string; label: string }[];
  features: { ref: string; label: string; description: string }[];
  passwordPolicy: { minimumLength: number; maximumLength: number };
};
type Wanted = { username: string; roleRef: string; status: "active" | "disabled"; teamRef: string; featureRefs: string[] };
type Preview = { allowed: boolean; blockers: string[]; consequences: string[]; token: string; draft: unknown };
type Operation = "create" | "update" | "delete";

/** What each role can really do. The server decides every call by the same rules. */
const ROLES: { ref: string; name: string; does: string; not: string }[] = [
  { ref: "member", name: "User",
    does: "Registers their own applications, signs in to them, connects their own AI clients, sees their own Work and files, and changes their own password, authenticator app and timezone.",
    not: "Sees or changes nobody else." },
  { ref: "team_admin", name: "Group Administrator",
    does: "All of that, and manages the users of one group: adds, changes, disables and deletes them, turns functions on or off, sees what they have open and can end it, resets a password or an authenticator app, and reads the group's audit.",
    not: "Does not see other groups, does not change this server, and never gets a user's sign-ins, screens or files." },
  { ref: "server_admin", name: "Platform Administrator",
    does: "Manages all users and groups, and this server: its address, certificates, backups, retention, alerts and health.",
    not: "Never gets a user's sign-ins, screens or files either." },
];

export function Roles() {
  return (
    <details>
      <summary>What each role may do</summary>
      <div className="reach-stack">
        {ROLES.map((role) => (
          <section key={role.ref} className="reach-field">
            <strong>{role.name}</strong>
            <div>{role.does}</div>
            <div className="reach-meta">{role.not}</div>
          </section>
        ))}
        <p className="reach-meta">A role says whom somebody may manage. What a user may work with is set apart from it: the functions Browser, Native API and RDP, and for RDP the desktops. A function works when it is on for the user and for the group.</p>
      </div>
    </details>
  );
}

const DIFFER: [keyof Account, string][] = [["roleRef", "role"], ["status", "status"], ["teamRef", "group"], ["featureRefs", "functions"]];
/** What somebody else changed on this very account while the form was open. */
function changedOn(before: Account | undefined, after: Account | undefined) {
  if (!before) return [];
  if (!after) return ["it was deleted"];
  return DIFFER.filter(([key]) => JSON.stringify([before[key]].flat().sort()) !== JSON.stringify([after[key]].flat().sort())).map(([, word]) => word);
}

export function Users({ admin }: { admin: Admin }) {
  const query = new URLSearchParams(location.search);
  const [state, setState] = useState<Directory | null>(null);
  const [problem, setProblem] = useState("");
  const [open, setOpen] = useState<string | null>(query.get("user"));
  const [adding, setAdding] = useState(query.has("new"));
  const [said, setSaid] = useState<Said>(null);
  const [filter, setFilter] = useState("");
  async function load() {
    const next = await read<Directory>("users");
    setState(next);
    setProblem("");
    return next;
  }
  useEffect(() => { load().catch((cause) => setProblem(cause instanceof Error ? cause.message : "The users cannot be read.")); }, []);
  function show(user: string | null, add = false) {
    setOpen(user);
    setAdding(add);
    setSaid(null);
    history.replaceState(null, "", user ? `${HERE}?user=${encodeURIComponent(user)}` : HERE);
  }
  const role = (ref: string) => state?.roles.find((r) => r.ref === ref)?.label ?? ref;
  const wanted = filter.trim().toLowerCase();
  const listed = state?.accounts.filter((a) => [a.username, a.teamRef ?? "", role(a.roleRef)].some((text) => text.toLowerCase().includes(wanted))) ?? [];
  const account = state?.accounts.find((a) => a.id === open);
  const chosen = adding || !!account;
  return (
    <>
      <Told said={said} />
      {problem && <p role="alert">{problem}</p>}
      <Card><Roles /></Card>
      {state && (
        <div className="reach-split" data-selected={chosen}>
          <Card>
            <div className="reach-stack">
              <div className="reach-line"><h2>Users</h2><Button onClick={() => show(null, true)}>Add user</Button></div>
              {state.accounts.length > 6 && <Text label="Find a user, a group or a role" value={filter} set={setFilter} type="search" />}
              <ul className="reach-list">
                {listed.map((a) => (
                  <li key={a.id} className="reach-line" data-user={a.id}>
                    <div className="reach-grow">
                      <div className="reach-label">
                        <a href={`${HERE}?user=${encodeURIComponent(a.id)}`} aria-current={a.id === open ? "true" : undefined}
                          onClick={(event) => { if (!event.metaKey && !event.ctrlKey && !event.shiftKey) { event.preventDefault(); show(a.id); } }}>{a.username}</a>
                      </div>
                      <div className="reach-meta">{role(a.roleRef)} · {a.teamRef ?? "No group"}</div>
                    </div>
                    {a.id === state.currentUserId && <span className="reach-meta">You</span>}
                    {a.status === "disabled" && <StatusBadge tone="warning">Disabled</StatusBadge>}
                  </li>
                ))}
              </ul>
              {!listed.length && <p>{state.accounts.length ? "No user matches." : "There is no user yet."}</p>}
            </div>
          </Card>
          {chosen && (
            <Card>
              <button type="button" className="reach-back dr-button dr-button--secondary dr-button--md" onClick={() => show(null)}>← All users</button>
              <Form key={adding ? "+" : open} directory={state} account={adding ? undefined : account} reload={load} timezone={admin.timezone}
                group={adding ? query.get("new") ?? undefined : undefined} cancel={() => show(null)}
                done={(user, text) => { show(user); setSaid(text); scrollTo({ top: 0 }); }} />
            </Card>
          )}
        </div>
      )}
      {state?.canManageTeams && <p className="reach-meta">Groups are made and managed under <a href="/native-login/member/portal/administration/groups">Groups</a>.</p>}
    </>
  );
}

function Form({ directory, account, reload, timezone, group, cancel, done }: {
  directory: Directory; account?: Account; reload: () => Promise<Directory>; timezone?: string; group?: string;
  cancel: () => void; done: (user: string | null, said: Said) => void;
}) {
  const start = (): Wanted => account
    ? { username: account.username, roleRef: account.roleRef, status: account.status, teamRef: account.teamRef ?? "", featureRefs: account.featureRefs }
    : { username: "", roleRef: "member", status: "active", teamRef: group ?? (directory.teams.length === 1 ? directory.teams[0]!.ref : ""), featureRefs: ["browser", "api"].filter((ref) => directory.features.some((f) => f.ref === ref)) };
  const [want, setWant] = useState(start);
  const [password, setPassword] = useState("");
  const [reveal, setReveal] = useState(false);
  const [renew, setRenew] = useState(false);
  const [preview, setPreview] = useState<{ asked: Preview; operation: Operation; draft: object } | null>(null);
  const { busy, said, work } = useWork();
  const seen = useRef(directory);
  const reviewed = useRef<HTMLDivElement>(null);
  const time = clock(timezone);
  const engines = directory.features.filter((f) => !f.ref.startsWith(DESKTOP)), desktops = directory.features.filter((f) => f.ref.startsWith(DESKTOP));
  const rdp = want.featureRefs.includes("rdp");
  const edit = (change: Partial<Wanted>) => { setWant({ ...want, ...change }); setPreview(null); };
  const toggle = (ref: string, on: boolean) => edit({ featureRefs: on ? [...want.featureRefs, ref] : want.featureRefs.filter((x) => x !== ref) });
  const secret = !account || renew;

  /**
   * Asks what the change would do. When the accounts moved on meanwhile, the list is read again and what was typed stays:
   * a change somewhere else needs nothing from the person, one of this very account has to be looked at first.
   */
  async function ask(operation: Operation): Promise<Said | void> {
    const draft = (revision: string) => ({
      operation, ...(account ? { accountId: account.id } : {}), username: want.username.trim(), roleRef: want.roleRef, status: want.status,
      expectedRevision: revision, passwordChange: operation !== "delete" && secret, ...(want.teamRef ? { teamRef: want.teamRef } : {}), featureRefs: want.featureRefs,
    });
    let asked = draft(seen.current.revision);
    try {
      setPreview({ asked: await write<Preview>("users/preview", { draft: asked }), operation, draft: asked });
      return;
    } catch (cause) {
      if (!isStale(cause)) throw cause;
    }
    const now = await reload();
    const before = seen.current.accounts.find((a) => a.id === account?.id), after = now.accounts.find((a) => a.id === account?.id);
    seen.current = now;
    const other = changedOn(before, after);
    if (other.length) {
      setPreview(null);
      return { tone: "warning", text: `Somebody changed ${account?.username} meanwhile: ${other.join(", ")}. Nothing of yours was saved. Your entries are still here; compare them with “Now” below and review again.` };
    }
    asked = draft(now.revision);
    setPreview({ asked: await write<Preview>("users/preview", { draft: asked }), operation, draft: asked });
  }
  const review = (operation: Operation) => work(async () => {
    const told = await ask(operation);
    requestAnimationFrame(() => reviewed.current?.focus());
    return told;
  });
  const apply = () => work(async () => {
    if (!preview) return;
    let made: { warning?: string };
    try {
      made = await write("users/apply", { draft: preview.draft, previewToken: preview.asked.token, ...(preview.operation !== "delete" && secret ? { password } : {}) });
    } catch (cause) {
      if (cause instanceof Lost) {
        setPreview(null);
        seen.current = await reload().catch(() => seen.current);
      }
      if (!isStale(cause)) throw cause;
      const told = await ask(preview.operation);
      return told ?? { tone: "warning", text: "Another account or group was changed just before. Nothing of yours was saved yet. Look at what happens below and confirm once more." };
    }
    seen.current = await reload();
    setPassword("");
    setRenew(false);
    setPreview(null);
    const name = want.username.trim();
    done(preview.operation === "delete" ? null : name, made.warning ? { tone: "warning", text: made.warning } : {
      tone: "success", text: preview.operation === "create" ? `${name} can sign in now with the password you entered, and chooses another one first.` : preview.operation === "delete" ? `The account ${name} was deleted.` : `The changes of ${name} are saved.`,
    });
  });
  const now = directory.accounts.find((a) => a.id === account?.id);
  const { minimumLength: least, maximumLength: most } = directory.passwordPolicy;
  const group_ = directory.teams.find((t) => t.ref === want.teamRef);
  return (
    <form className="reach-stack" aria-label={account ? `Change ${account.username}` : "Add user"} onSubmit={submitted(() => void review(account ? "update" : "create"))}>
      <h2>{account ? account.username : "Add user"}</h2>
      <Told said={said} />
      {now && (
        <Facts rows={[
          ["Now", [directory.roles.find((r) => r.ref === now.roleRef)?.label, now.teamRef ?? "No group", now.status === "active" ? "Active" : "Disabled"].join(" · ")],
          ["Created", now.createdAt ? time(now.createdAt) : "Unknown (before accounts were recorded)"],
          ["Last sign-in", now.lastSignInAt ? time(now.lastSignInAt) : "Not yet"],
          ["Authenticator app", now.mfaRequired ? "On" : "Off"],
          ...(now.note ? [["Note", now.note] as [string, string]] : []),
        ]} />
      )}
      {!account && <Text label="Username" hint="The name to sign in with. It cannot be changed later." value={want.username} set={(username) => edit({ username })} maxLength={64} required disabled={busy} />}
      {account && <Check label="Give a new password" on={renew} set={(on) => { setRenew(on); setPassword(""); setPreview(null); }} disabled={busy} />}
      {secret && (
        <Field label={account ? "New password" : "First password"} hint={`${least} to ${most} characters. It has to be replaced at the next sign-in.`}>
          {(id, hint) => <>
            <input id={id} aria-describedby={hint} className="dr-input" type={reveal ? "text" : "password"} autoComplete="new-password" minLength={least} maxLength={most} required value={password} disabled={busy} onChange={(e) => { setPassword(e.target.value); setPreview(null); }} />
            <div className="reach-actions">
              <Button type="button" variant="secondary" disabled={busy} onClick={() => { setPassword(generated()); setReveal(true); setPreview(null); }}>Generate password</Button>
              {password && <Button type="button" variant="secondary" disabled={busy} onClick={() => setReveal(!reveal)}>{reveal ? "Hide" : "Show"}</Button>}
            </div>
          </>}
        </Field>
      )}
      <Choice label="Role" hint={ROLES.find((r) => r.ref === want.roleRef)?.does} value={want.roleRef} set={(roleRef) => edit({ roleRef })} disabled={busy} options={directory.roles.map((r) => [r.ref, r.label])} />
      <Choice label="Group" hint={group_ ? undefined : "A User and a Group Administrator belong to a group."} value={want.teamRef} set={(teamRef) => edit({ teamRef })} disabled={busy}
        options={[...(directory.canManageTeams || !want.teamRef ? [["", "No group"] as [string, string]] : []), ...directory.teams.map((t): [string, string] => [t.ref, t.label])]} />
      {want.teamRef && <p className="reach-meta"><a href={groupPath(want.teamRef)}>Open the group</a></p>}
      {account && <Choice label="Status" value={want.status} set={(status) => edit({ status: status as Wanted["status"] })} disabled={busy} options={[["active", "Active"], ["disabled", "Disabled"]]} />}
      <fieldset className="reach-field reach-stack">
        <legend>May use</legend>
        {engines.map((f) => (
          <div key={f.ref}>
            <Check label={f.label} on={want.featureRefs.includes(f.ref)} set={(on) => toggle(f.ref, on)} disabled={busy} />
            <div className="reach-meta">{f.description}</div>
          </div>
        ))}
        {rdp && <Desktops desktops={desktops} chosen={want.featureRefs} toggle={toggle} busy={busy} />}
      </fieldset>
      {!preview && (
        <div className="reach-actions">
          <Button type="submit" disabled={busy}>{account ? "Review changes" : "Review"}</Button>
          <Button type="button" variant="secondary" disabled={busy} onClick={cancel}>Cancel</Button>
        </div>
      )}
      {preview && (
        <div className="reach-field reach-stack" ref={reviewed} tabIndex={-1} role="group" aria-label="Review">
          <h3>{preview.asked.allowed ? preview.operation === "delete" ? `Delete ${want.username}?` : "What happens" : "This is not possible"}</h3>
          <ul className="reach-plain">
            {(preview.asked.allowed ? preview.asked.consequences : preview.asked.blockers).map((text) => <li key={text}>{text}</li>)}
            {preview.asked.allowed && !preview.asked.consequences.length && <li>Nothing that is open ends.</li>}
          </ul>
          <div className="reach-actions">
            {preview.asked.allowed && <Button type="button" variant={preview.operation === "delete" ? "danger" : "primary"} disabled={busy} onClick={() => void apply()}>
              {preview.operation === "create" ? "Create user" : preview.operation === "delete" ? "Delete user" : "Save changes"}</Button>}
            <Button type="button" variant="secondary" disabled={busy} onClick={() => setPreview(null)}>Back to the form</Button>
          </div>
        </div>
      )}
      {account && !preview && (
        <div className="reach-actions">
          {now?.mfaRequired && (
            <Sure label="Reset authenticator" disabled={busy}
              question={`${account.username} is signed out everywhere and signs in with the password alone until the app is set up again. The recovery codes stop working. AI connections and Work go on.`}
              run={() => void work(async () => {
                await write("mfa/reset", { username: account.username });
                seen.current = await reload();
                return { tone: "success", text: `The authenticator app of ${account.username} was removed.` };
              })} />
          )}
          {account.id !== directory.currentUserId && <Button type="button" variant="secondary" disabled={busy} onClick={() => void review("delete")}>Delete user…</Button>}
        </div>
      )}
    </form>
  );
}

/** Letters and digits that are not mistaken for one another when somebody types them. */
function generated() {
  const from = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
  return Array.from(crypto.getRandomValues(new Uint32Array(20)), (n) => from[n % from.length]).join("");
}

/** RDP is the function; the desktops are what it may reach. They are asked for only when RDP is on, and found by name. */
function Desktops({ desktops, chosen, toggle, busy }: { desktops: Directory["features"]; chosen: string[]; toggle: (ref: string, on: boolean) => void; busy: boolean }) {
  const [filter, setFilter] = useState("");
  const picked = desktops.filter((d) => chosen.includes(d.ref));
  const name = (d: Directory["features"][number]) => d.label.replace(/^Desktop · /, "");
  const listed = desktops.filter((d) => name(d).toLowerCase().includes(filter.trim().toLowerCase()));
  return (
    <div className="reach-stack" role="group" aria-label="Desktops for RDP">
      <strong>Desktops for RDP</strong>
      <div className="reach-meta">{!desktops.length ? "No desktop is set up on this server." : picked.length ? `Chosen: ${picked.map(name).join(", ")}` : "None chosen: RDP is on, and there is nothing it may open yet."}</div>
      {desktops.length > 6 && <Text label="Find a desktop" value={filter} set={setFilter} type="search" />}
      <div className="reach-scroll">
        {listed.map((d) => <Check key={d.ref} label={name(d)} on={chosen.includes(d.ref)} set={(on) => toggle(d.ref, on)} disabled={busy} />)}
      </div>
    </div>
  );
}
