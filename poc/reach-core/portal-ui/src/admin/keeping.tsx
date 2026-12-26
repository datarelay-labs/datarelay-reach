import { useEffect, useState } from "react";
import { Alert, Button } from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Check, Facts, Panel, submitted, Sure, Text, Told, useArea, useWork } from "./parts";
import { clock, size } from "./time";

type Backups = {
  backups: { id: string; created: string; actor: string; kind: string; bytes: number; files: number }[];
  limit: number; waiting: boolean; directory: string;
  lastRestore: null | { good: boolean; id: string; time: string; text: string };
};

export function Backup({ admin }: { admin: Admin }) {
  const { state, error, load } = useArea<Backups>("backup");
  const { busy, said, setSaid, work } = useWork();
  const [restarting, setRestarting] = useState(false);
  const time = clock(admin.timezone);
  // After a restore the server starts again; the page asks until it answers.
  useEffect(() => {
    if (!restarting) return;
    let over = false;
    const timer = setInterval(async () => {
      const now = await read<Backups>("backup").catch(() => null);
      if (over || !now || now.waiting) return;
      setRestarting(false);
      setSaid(null);
      void load();
    }, 2500);
    return () => { over = true; clearInterval(timer); };
  }, [restarting]);
  if (restarting) return <Alert tone="info" title="Reach restores the backup"><p>It starts again and this page comes back by itself. You may have to sign in again.</p></Alert>;
  return (
    <>
      <Panel title="Backups on this server"
        intro="A backup holds the accounts, teams, registered applications, saved sign-ins, AI connections and settings of this Reach. Captured files, the address and its certificates are not in it.">
        <Told said={said} />
        {error && <p role="alert">{error}</p>}
        {state?.lastRestore && (
          <Alert tone={state.lastRestore.good ? "success" : "critical"} title={state.lastRestore.good ? "The last restore worked" : "The last restore did not work"}>
            <p>{time(state.lastRestore.time)} · {state.lastRestore.text}</p>
          </Alert>
        )}
        <div className="reach-actions">
          <Button disabled={busy || !state || state.backups.length >= state.limit}
            onClick={() => void work(async () => { await write("backup/create", {}); await load(); return { tone: "success", text: "The backup was written and checked." }; })}>Back up now</Button>
          <Button variant="secondary" disabled={busy} onClick={() => void load()}>Refresh</Button>
        </div>
        {state && (
          <>
            <p className="reach-meta">{state.backups.length} of at most {state.limit}, in {state.directory}. Copy that folder elsewhere to be safe when the server itself is lost.</p>
            <ul className="reach-list">
              {state.backups.map((backup) => (
                <li className="reach-line" key={backup.id}>
                  <div className="reach-grow">
                    <div className="reach-label">{time(backup.created)}</div>
                    <div className="reach-meta">{backup.kind === "before_restore" ? "Made by itself before a restore" : `Made by ${backup.actor}`} · {backup.files} files · {size(backup.bytes)}</div>
                  </div>
                  <Sure label="Restore" disabled={busy}
                    question="Registered applications and settings go back to how they were then. Accounts, teams, passwords, AI connections and the audit stay as they are now, so nobody who was removed comes back. Reach starts again, and open browsers and desktops end. The present state is backed up first."
                    run={() => void work(async () => { await write("backup/restore", { id: backup.id }); setRestarting(true); })} />
                  <Sure label="Delete" question="This backup cannot be brought back." disabled={busy}
                    run={() => void work(async () => { await write("backup/delete", { id: backup.id }); await load(); return { tone: "success", text: "The backup was deleted." }; })} />
                </li>
              ))}
            </ul>
            {!state.backups.length && <p>There is no backup yet.</p>}
          </>
        )}
      </Panel>
    </>
  );
}

type Rule = { enabled: boolean; days: number };
type Policy = { audit: Rule; backups: Rule };
type Keeping = {
  policy: Policy; due: { audit: number; backups: number }; held: { audit: number; backups: number }; least: { audit: number; backups: number };
  last: null | { time: string; text: string };
};
const KINDS = [["audit", "Audit entries"], ["backups", "Backups"]] as const;

export function Retention({ admin }: { admin: Admin }) {
  const { state, error, load } = useArea<Keeping>("retention");
  const { busy, said, work } = useWork();
  const [draft, setDraft] = useState<Record<"audit" | "backups", { enabled: boolean; days: string }> | null>(null);
  useEffect(() => {
    if (state) setDraft({ audit: { ...state.policy.audit, days: String(state.policy.audit.days) }, backups: { ...state.policy.backups, days: String(state.policy.backups.days) } });
  }, [state]);
  const time = clock(admin.timezone);
  const save = () => work(async () => {
    if (!state || !draft) return;
    const rule = (kind: "audit" | "backups"): Rule => {
      const days = Number(draft[kind].days);
      if (!Number.isInteger(days) || days < state.least[kind] || days > 3650) throw new Error(`Keep them for ${state.least[kind]} to 3650 days.`);
      return { enabled: draft[kind].enabled, days };
    };
    await write("retention/save", { policy: { audit: rule("audit"), backups: rule("backups") }, expected: state.policy });
    await load();
    return { tone: "success", text: "Saved. It is applied once a day, and when you run it here." };
  });
  const due = state ? state.due.audit + state.due.backups : 0;
  return (
    <>
      <Told said={said} />
      {error && <p role="alert">{error}</p>}
      {state && draft && (
        <>
          <Panel title="How long things are kept" intro="What is older is deleted for good. Files of Work have times of their own, shown in Evidence.">
            <form className="reach-stack" onSubmit={submitted(() => void save())}>
              {KINDS.map(([kind, label]) => (
                <fieldset key={kind} className="reach-field reach-stack" disabled={busy}>
                  <legend>{label}</legend>
                  <Check label={`Delete ${label.toLowerCase()} when they are old`} on={draft[kind].enabled} set={(enabled) => setDraft({ ...draft, [kind]: { ...draft[kind], enabled } })} />
                  <Text label="Keep for days" inputMode="numeric" maxLength={4} value={draft[kind].days} set={(days) => setDraft({ ...draft, [kind]: { ...draft[kind], days } })} disabled={!draft[kind].enabled} hint={`At least ${state.least[kind]}`} />
                </fieldset>
              ))}
              <Button type="submit" disabled={busy}>Save</Button>
            </form>
          </Panel>
          <Panel title="Now">
            <Facts rows={[
              ...KINDS.map(([kind, label]): [string, string] => [label, `${state.held[kind]} kept, ${state.due[kind]} due for deletion`]),
              ["Last run", state.last ? `${time(state.last.time)} · ${state.last.text}` : "Not yet"],
            ]} />
            <Sure label="Delete what is due now" disabled={busy || due === 0} question={`${due} item${due === 1 ? "" : "s"} are deleted for good.`}
              run={() => void work(async () => { await write("retention/run", {}); await load(); return { tone: "success", text: "What was due was deleted." }; })} />
          </Panel>
        </>
      )}
    </>
  );
}
