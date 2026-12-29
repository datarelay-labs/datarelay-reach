import { useEffect, useRef, useState } from "react";
import { Alert, Button } from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Check, Facts, Field, Panel, submitted, Sure, Text, Told, useArea, useWork } from "./parts";
import { clock, size } from "./time";

type Backups = {
  contents: [string, boolean][];
  backups: { id: string; created: string; actor: string; kind: string; bytes: number; files: number }[];
  limit: number; waiting: boolean; directory: string;
  lastRestore: null | { job: string; good: boolean; id: string; time: string; text: string };
  /** A restore that waits for the start or is under way. */
  restore: null | { job: string; id: string; actor: string; asked: string; state: "waiting" | "running" };
};

function saveAs(name: string, file: Blob) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(file);
  link.download = name;
  link.click();
  // The browser has taken the file over by then.
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
}

export function Backup({ admin }: { admin: Admin }) {
  const { state, error, load } = useArea<Backups>("backup");
  const { busy, said, setSaid, work } = useWork();
  // The restore this page asked for, by its id, until it is known what came of it.
  const [restoring, setRestoring] = useState("");
  const [leaving, setLeaving] = useState("");
  const time = clock(admin.timezone);
  // After a restore the server starts again; the page asks until it answers.
  useEffect(() => {
    if (!restoring) return;
    let over = false;
    const timer = setInterval(async () => {
      const now = await read<Backups>("backup").catch(() => null);
      if (over || !now || now.restore?.job === restoring) return;
      const ended = now.lastRestore?.job === restoring ? now.lastRestore : null;
      setRestoring("");
      setSaid(ended ? { tone: ended.good ? "success" : "critical", text: ended.text }
        : { tone: "critical", text: "Reach answers again and does not say what came of this restore. The audit shows it." });
      void load();
    }, 2500);
    return () => { over = true; clearInterval(timer); };
  }, [restoring]);
  if (restoring) return <Alert tone="info" title="Reach restores the backup"><p>It starts again and this page comes back by itself. You may have to sign in again.</p></Alert>;
  return (
    <>
      <Panel title="Backups on this server"
        intro="The settings and records of Reach. What a downloaded file holds is listed below.">
        <Told said={said} />
        {error && <p role="alert">{error}</p>}
        {state?.restore && (
          <Alert tone="info" title="A backup is about to be restored">
            <p>{state.restore.actor} asked for it at {time(state.restore.asked)}. Reach starts again for it.</p>
          </Alert>
        )}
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
                    <div className="reach-meta">{backup.kind === "before_restore" ? "Made by itself before a restore" : backup.kind === "interrupted" ? "Found whole after an interruption" : `Made by ${backup.actor}${backup.kind === "imported" ? ", brought in as a file" : ""}`} · {backup.files} files · {size(backup.bytes)}</div>
                  </div>
                  <Button variant="secondary" disabled={busy} aria-expanded={leaving === backup.id} onClick={() => setLeaving(leaving === backup.id ? "" : backup.id)}>Download</Button>
                  <Sure label="Restore" disabled={busy || state.waiting}
                    question="Access to registered applications and desktops stays as it is now. Accounts, teams, passwords, AI connections and the audit stay as they are now, so nobody who was removed comes back. Reach starts again, and open browsers and desktops end. The present state is backed up first."
                    run={() => void work(async () => { setRestoring((await write<{ job: string }>("backup/restore", { id: backup.id })).job); })} />
                  <Sure label="Delete" question="This backup cannot be brought back." disabled={busy}
                    run={() => void work(async () => { await write("backup/delete", { id: backup.id }); await load(); return { tone: "success", text: "The backup was deleted." }; })} />
                  {leaving === backup.id && (
                    <Passphrase again label="Download file" busy={busy} hint="12 to 128 characters. Without it the file cannot be opened, and nobody can tell you what it was."
                      run={(passphrase) => void work(async () => {
                        type Part = { download: string; at: number; bytes: number; data: string };
                        const name = `reach-backup-${backup.id}.reachbackup`;
                        // Each part is handed to the browser as it comes, which keeps large ones on disk and not in this page.
                        const parts: Blob[] = [];
                        let part = await write<Part>("backup/export", { id: backup.id, passphrase });
                        for (;;) {
                          parts.push(new Blob([Uint8Array.from(atob(part.data), (c) => c.charCodeAt(0))]));
                          if (part.at >= part.bytes) break;
                          part = await write<Part>("backup/export", { download: part.download, at: part.at });
                        }
                        const file = new Blob(parts, { type: "application/octet-stream" });
                        if (file.size !== part.bytes) throw new Error("The file did not arrive whole. Nothing was saved; download it again.");
                        saveAs(name, file);
                        setLeaving("");
                        return { tone: "success", text: `${name} was downloaded. Keep the file and the passphrase in different places.` };
                      })} />
                  )}
                </li>
              ))}
            </ul>
            {!state.backups.length && <p>There is no backup yet.</p>}
            <Facts rows={[
              ["In a downloaded file", state.contents.filter(([, included]) => included).map(([item]) => item).join(", ")],
              ["Not in it", state.contents.filter(([, included]) => !included).map(([item]) => item).join(", ")],
            ]} />
          </>
        )}
      </Panel>
      <BringIn loaded={load} time={time} full={Boolean(state && state.backups.length >= state.limit)} />
    </>
  );
}

/** Asks for the passphrase of a file, twice when it is a new one. */
function Passphrase({ label, hint, again, busy, run }: { label: string; hint: string; again?: boolean; busy: boolean; run: (passphrase: string) => void }) {
  const [typed, setTyped] = useState(""), [second, setSecond] = useState("");
  const differs = Boolean(again && second && second !== typed);
  return (
    <form className="reach-stack" onSubmit={submitted(() => { setTyped(""); setSecond(""); run(typed); })}>
      <Field label="Passphrase of the file" hint={hint}>
        {(id, described) => <input id={id} aria-describedby={described} className="dr-input" type="password" autoComplete="off" minLength={12} maxLength={128} required value={typed} disabled={busy} onChange={(e) => setTyped(e.target.value)} />}
      </Field>
      {again && (
        <Field label="Passphrase again">
          {(id) => <input id={id} className="dr-input" type="password" autoComplete="off" maxLength={128} required value={second} disabled={busy} onChange={(e) => setSecond(e.target.value)} />}
        </Field>
      )}
      {differs && <p role="alert">The two passphrases differ.</p>}
      <div><Button type="submit" disabled={busy || typed.length < 12 || (again && typed !== second)}>{label}</Button></div>
    </form>
  );
}

/** What goes to the server in one call. The address in front of Reach takes no larger ones. */
const PART = 120_000;

function encoded(bytes: Uint8Array) {
  let text = "";
  for (let at = 0; at < bytes.length; at += 8192) text += String.fromCharCode(...bytes.subarray(at, at + 8192));
  return btoa(text);
}

function BringIn({ loaded, time, full }: { loaded: () => Promise<unknown>; time: (at: string) => string; full: boolean }) {
  const { busy, said, work } = useWork();
  const [file, setFile] = useState<File | null>(null);
  const field = useRef<HTMLInputElement>(null);
  const bring = (passphrase: string) => work(async () => {
    if (!file) return;

    let upload: string | null = null;
    for (let at = 0; at < file.size || at === 0; at += PART) {
      const done: { upload: string } = await write("backup/upload", { upload, at, data: encoded(new Uint8Array(await file.slice(at, at + PART).arrayBuffer())) });
      upload = done.upload;
    }
    const { imported } = await write<{ imported: { created: string; fits: boolean } }>("backup/import", { upload, passphrase });
    setFile(null);
    if (field.current) field.current.value = "";
    await loaded();
    return imported.fits
      ? { tone: "success", text: `The backup of ${time(imported.created)} is in the list now. Nothing else was changed. Restore puts it back.` }
      : { tone: "warning", text: `The backup of ${time(imported.created)} is in the list, but it cannot be restored here now: the record of changes sent to products is not the one of this Reach.` };
  });
  return (
    <Panel title="Bring in a backup file" intro="A file that was downloaded from this Reach. It is checked and added to the list above; nothing is restored by that.">
      <Told said={said} />
      <Field label="Backup file" hint="Ends in .reachbackup">
        {(id, described) => <input ref={field} id={id} aria-describedby={described} className="dr-input" type="file" accept=".reachbackup" disabled={busy || full} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />}
      </Field>
      {full && <p>The server keeps no more backups. Delete one first.</p>}
      {file && <Passphrase label="Check and add" busy={busy} hint="The one that was chosen when the file was downloaded." run={(passphrase) => void bring(passphrase)} />}
    </Panel>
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
  const keep = () => work(async () => {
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
            <form className="reach-stack" onSubmit={submitted(() => void keep())}>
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
