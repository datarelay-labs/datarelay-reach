import { useMemo, useState } from "react";
import {
  AuditExplorerPage, Button, DisplayTimezoneSettings, PasswordManagementPage, SessionManagementPage, SystemHealthPage, UserManagementPage,
  type AuditExplorerAdapter, type DisplayTimezoneSettingsProps, type PasswordManagementAdapter, type SessionManagementAdapter,
  type SystemHealthAdapter, type SystemHealthSummary, type UserDirectory, type UserManagementAdapter,
} from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Choice, Panel, submitted, Sure, Text, Told, useArea, useWork } from "./parts";
import { SignInFacts, type Seen } from "./mfa";
import { AlertSettings, SupportBundle, useAlerts } from "./operations";
import { clock } from "./time";

type Directory = Omit<UserDirectory, "accounts"> & { canManageTeams: boolean; accounts: (UserDirectory["accounts"][number] & Seen)[] };

/** As the shared page knows it. */
async function directory(): Promise<UserDirectory> {
  const { accounts, ...rest } = await read<Directory>("users");
  return { ...rest, accounts: accounts.map(({ createdAt, lastSignInAt, ...account }) => account) };
}

const users = (): UserManagementAdapter => ({
  read: directory,
  preview: (draft) => write("users/preview", { draft }),
  apply: (request) => write("users/apply", request),
});

export function Users({ admin }: { admin: Admin }) {
  // A new adapter makes the shared page read again, after the teams changed.
  const [turn, setTurn] = useState(0);
  const adapter = useMemo(users, [turn]);
  const asked = new URLSearchParams(location.search).get("user");
  return (
    <>
      <UserManagementPage adapter={adapter} canRead canManage {...(asked ? { openAccountId: asked } : {})} />
      <Details key={turn} timezone={admin.timezone} />
      <Teams changed={() => setTurn((n) => n + 1)} />
    </>
  );
}

function Details({ timezone }: { timezone?: string }) {
  const { state, load } = useArea<Directory>("users");
  return state && <SignInFacts accounts={state.accounts} timezone={timezone} changed={load} />;
}

function Teams({ changed }: { changed: () => void }) {
  const { state, load } = useArea<Directory>("users");
  const { busy, said, work } = useWork();
  const [name, setName] = useState("");
  if (!state?.canManageTeams) return null;
  const change = (action: "create" | "delete", team: string) => work(async () => {
    // The accounts above may have been changed since; the list of teams is what counts here.
    const now = await read<Directory>("users");
    await write(`teams/${action}`, { name: team, expectedRevision: now.revision });
    if (action === "create") setName("");
    changed();
    await load();
    return { tone: "success", text: action === "create" ? `The team ${team} exists now.` : `The team ${team} was deleted.` };
  });
  return (
    <Panel title="Teams" intro="A Team Administrator manages the people of one team. A team can be deleted when nobody is in it.">
      <Told said={said} />
      <ul className="reach-list">
        {(state.teams ?? []).map(({ ref, label }) => (
          <li key={ref} className="reach-line">
            <div className="reach-grow"><div className="reach-label">{label}</div></div>
            <a href={`/native-login/member/portal/team?team=${encodeURIComponent(ref)}`}>Open team</a>
            <Sure label="Delete team" question={`Delete the team ${label}?`} disabled={busy} run={() => void change("delete", ref)} />
          </li>
        ))}
      </ul>
      {!state.teams?.length && <p>There is no team yet.</p>}
      <form className="reach-actions" onSubmit={submitted(() => void change("create", name.trim()))}>
        <Text label="Name of a new team" value={name} set={setName} maxLength={64} required disabled={busy} />
        <Button type="submit" disabled={busy || !name.trim()}>Create team</Button>
      </form>
    </Panel>
  );
}

const own: PasswordManagementAdapter = {
  read: () => read("password"),
  change: ({ currentPassword, newPassword }) => write("password", { currentPassword, newPassword }),
};

export function Password() {
  return <PasswordManagementPage adapter={own} canRead canChange />;
}

const sessions: SessionManagementAdapter = {
  read: (subject) => read("sessions" + (subject ? `?subject=${encodeURIComponent(subject)}` : "")),
  revoke: (request) => write("sessions/revoke", request),
};

export function Sessions({ admin }: { admin: Admin }) {
  const [person, setPerson] = useState("");
  return (
    <>
      {admin.authority !== "none" && <Whose value={person} set={setPerson} />}
      <SessionManagementPage key={person} adapter={sessions} canRead canRevoke {...(person ? { subject: person } : {})} />
      <p className="reach-meta">
        These are browsers signed in to Reach. AI clients are connections of their own: <a href="/native-login/member/portal/clients">AI clients</a>.
        {" "}<a href="/native-login/member/portal/sign-ins">What ends what</a>
      </p>
    </>
  );
}

function Whose({ value, set }: { value: string; set: (id: string) => void }) {
  const { state } = useArea<Directory>("users");
  if (!state) return null;
  const others = state.accounts.filter((a) => a.id !== state.currentUserId).map((a): [string, string] => [a.id, a.username]);
  return <Choice label="Whose sessions" value={value} set={set} options={[["", `Mine (${state.currentUserId})`], ...others]} />;
}

type Zones = { resolvedTimezone: string; userTimezone: string | null; platformDefaultTimezone: string };
const timezone: DisplayTimezoneSettingsProps["adapter"] = {
  read: async () => {
    const { revision, value } = await read<{ revision: string; value: Zones }>("timezone");
    return { revision, effective: value };
  },
  configure: async (draft) => {
    await write("timezone", draft);
    return {};
  },
};

export function Timezone({ admin }: { admin: Admin }) {
  return <DisplayTimezoneSettings adapter={timezone} canEditPersonal canEditPlatform={admin.authority === "server"} />;
}

const audit: AuditExplorerAdapter = {
  query: ({ action, entityType, result, limit, offset }) => {
    const asked = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (action) asked.set("action", action);
    if (entityType) asked.set("entityType", entityType);
    if (result) asked.set("result", result);
    return read(`audit?${asked}`);
  },
};

export function Audit({ admin }: { admin: Admin }) {
  const formatTimestamp = useMemo(() => clock(admin.timezone), [admin.timezone]);
  return (
    <>
      {admin.authority === "team" && <p className="reach-meta">You see what concerns the team {admin.team}.</p>}
      <AuditExplorerPage adapter={audit} canRead formatTimestamp={formatTimestamp} examples={{ action: "account_created", entityType: "account" }} />
    </>
  );
}

type Health = { summary: SystemHealthSummary; info: { facts: { id: string; label: string; value: string }[] } };

export function HealthPage({ admin }: { admin: Admin }) {
  const [turn, setTurn] = useState(0);
  const alerts = useAlerts(admin.offers.includes("alerts"), turn);
  const adapter = useMemo((): SystemHealthAdapter => {
    // Both parts come with one answer, so the page asks once for the two.
    let asked: Promise<Health> | null = null;
    const once = () => {
      if (!asked) {
        asked = read<Health>("health");
        const over = () => { asked = null; };
        asked.then(over, over);
      }
      return asked;
    };
    return { readSummary: async () => (await once()).summary, readInfo: async () => (await once()).info };
  }, []);
  return (
    <>
      <SystemHealthPage adapter={adapter} canRead {...(alerts ? { alerts } : {})} />
      {alerts && <AlertSettings changed={() => setTurn((n) => n + 1)} />}
      {admin.offers.includes("support") && <SupportBundle />}
    </>
  );
}
