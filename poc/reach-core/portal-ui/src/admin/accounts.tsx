import { useMemo, useState } from "react";
import {
  AuditExplorerPage, PasswordManagementPage, SystemHealthPage,
  type AuditExplorerAdapter, type PasswordManagementAdapter, type SystemHealthAdapter, type SystemHealthSummary,
} from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Choice, Panel, Sure, Told, useArea, useWork } from "./parts";
import type { Directory } from "./users";
import { AlertSettings, SupportBundle, useAlerts } from "./operations";
import { clock } from "./time";

const own: PasswordManagementAdapter = {
  read: () => read("password"),
  change: ({ currentPassword, newPassword }) => write("password", { currentPassword, newPassword }),
};

export function Password() {
  return <PasswordManagementPage adapter={own} canRead canChange />;
}

type SignIn = { id: string; createdAt: string; lastSeenAt?: string; expiresAt?: string; deviceLabel?: string; source?: string; current?: boolean; revoked?: boolean; revocable?: boolean };
type SignIns = { revision: string; subject: string; sessions: SignIn[] };

export function Sessions({ admin }: { admin: Admin }) {
  const [person, setPerson] = useState("");
  return (
    <>
      {admin.authority !== "none" && <Whose value={person} set={setPerson} />}
      <SignInList key={person} person={person} timezone={admin.timezone} />
      <p className="reach-meta">
        These are browsers signed in to Reach. AI clients are connections of their own: <a href="/native-login/member/portal/clients">AI clients</a>.
        {" "}<a href="/native-login/member/portal/sign-ins">What ends what</a>
      </p>
    </>
  );
}

function SignInList({ person, timezone }: { person: string; timezone?: string }) {
  const path = "sessions" + (person ? `?subject=${encodeURIComponent(person)}` : "");
  const { state, error, load } = useArea<SignIns>(path);
  const { busy, said, work } = useWork();
  const time = clock(timezone);
  const end = (id: string) => work(async () => {
    // Other browsers signing in or out meanwhile do not matter to this one.
    const now = await read<SignIns>(path);
    await write("sessions/revoke", { subjectRef: now.subject, sessionId: id, expectedRevision: now.revision, confirm: true });
    await load();
    return { tone: "success", text: "That browser is signed out of Reach." };
  });
  return (
    <Panel title="Signed-in browsers" intro={state ? `Browsers in which ${state.subject} is signed in to Reach.` : undefined}>
      <Told said={said} />
      {error && <p role="alert">{error}</p>}
      {state && !state.sessions.length && <p>No browser is signed in.</p>}
      <ul className="reach-list">
        {state?.sessions.map((it) => (
          <li key={it.id} className="reach-line">
            <div className="reach-grow">
              <div className="reach-label">{it.deviceLabel ?? "A browser"}</div>
              <div className="reach-meta">
                Signed in {time(it.createdAt)} · last used {it.lastSeenAt ? time(it.lastSeenAt) : "not recorded"}{it.expiresAt && ` · ends ${time(it.expiresAt)}`}{it.source && ` · ${it.source}`}
              </div>
            </div>
            {it.current ? <span className="reach-meta">This browser</span> : it.revoked ? <span className="reach-meta">Signed out</span>
              : it.revocable && <Sure label="Sign out" question="That browser has to sign in again. AI connections and Work go on." disabled={busy} run={() => void end(it.id)} />}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function Whose({ value, set }: { value: string; set: (id: string) => void }) {
  const { state } = useArea<Directory>("users");
  if (!state) return null;
  const others = state.accounts.filter((a) => a.id !== state.currentUserId).map((a): [string, string] => [a.id, a.username]);
  return <Choice label="Whose sessions" value={value} set={set} options={[["", `Mine (${state.currentUserId})`], ...others]} />;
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
      {admin.authority === "team" && <p className="reach-meta">You see what concerns the group {admin.team}.</p>}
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
