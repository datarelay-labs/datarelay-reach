import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Alert, Button, Card } from "@datarelay-labs/foundation";
import { PageSection } from "../ui";
import { Lost, read, whenPasswordNeeded, words } from "./api";

/** One question for the password, in front of whatever needs it. */
export function PasswordAgain() {
  const box = useRef<HTMLDialogElement>(null);
  const field = useRef<HTMLInputElement>(null);
  const answer = useRef<((typed: string | null) => void) | null>(null);
  const [problem, setProblem] = useState("");
  const id = useId();
  useEffect(() => {
    whenPasswordNeeded((text) => new Promise((resolve) => {
      answer.current?.(null);
      answer.current = resolve;
      setProblem(text);
      if (field.current) field.current.value = "";
      if (!box.current?.open) box.current?.showModal();
      field.current?.focus();
    }));
  }, []);
  function done(typed: string | null) {
    const give = answer.current;
    answer.current = null;
    if (field.current) field.current.value = "";
    box.current?.close();
    give?.(typed);
  }
  return (
    <dialog ref={box} className="reach-dialog" aria-labelledby={id} onClose={() => { if (answer.current) done(null); }}>
      <form className="reach-stack" onSubmit={(event) => { event.preventDefault(); if (field.current?.value) done(field.current.value); }}>
        <h2 id={id}>Confirm with your password</h2>
        <p>This changes who can use Reach or how it is reached. Reach does not ask again for 15 minutes.</p>
        {problem && <p role="alert">{problem}</p>}
        <label className="dr-field">
          <span className="dr-field__label">Your password</span>
          <input ref={field} className="dr-input" type="password" autoComplete="current-password" maxLength={128} required />
        </label>
        <div className="reach-actions">
          <Button type="submit">Confirm</Button>
          <Button type="button" variant="secondary" onClick={() => done(null)}>Cancel</Button>
        </div>
      </form>
    </dialog>
  );
}

/** What an area is like now. `load` asks again and never shows an old state as the current one. */
export function useArea<T>(path: string) {
  const [state, setState] = useState<T | null>(null);
  const [error, setError] = useState("");
  const turn = useRef(0);
  const load = useCallback(async () => {
    const mine = ++turn.current;
    try {
      const value = await read<T>(path);
      if (mine === turn.current) { setState(value); setError(""); }
      return value;
    } catch (cause) {
      if (mine === turn.current) { setState(null); setError(words(cause)); }
      return null;
    }
  }, [path]);
  useEffect(() => { void load(); return () => { turn.current++; }; }, [load]);
  return { state, error, load };
}

export type Said = { tone: "success" | "critical" | "warning" | "info"; text: string } | null;

/** Runs one thing at a time and keeps what came of it. */
export function useWork() {
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState<Said>(null);
  const running = useRef(false);
  async function work(action: () => Promise<Said | void>) {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    setSaid(null);
    try {
      setSaid((await action()) ?? null);
    } catch (cause) {
      setSaid({ tone: cause instanceof Lost ? "warning" : "critical", text: words(cause) });
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  return { busy, said, setSaid, work };
}

const TITLES = { success: "Done", critical: "Not done", warning: "Look at this", info: "Under way" };
export function Told({ said }: { said: Said }) {
  // The alert itself says to assistive technology how urgent it is.
  return said && <Alert tone={said.tone} title={TITLES[said.tone]}>{said.text}</Alert>;
}

export function Panel({ title, intro, children }: { title: string; intro?: string; children: ReactNode }) {
  return (
    <PageSection title={title} description={intro}>
      <Card><div className="reach-stack">{children}</div></Card>
    </PageSection>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: (id: string, hint?: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="dr-field">
      <label className="dr-field__label" htmlFor={id}>{label}</label>
      {children(id, hint ? id + "-hint" : undefined)}
      {hint && <span className="reach-meta" id={id + "-hint"}>{hint}</span>}
    </div>
  );
}

export function Text({ label, hint, value, set, ...rest }: {
  label: string; hint?: string; value: string; set: (value: string) => void; disabled?: boolean;
  type?: string; inputMode?: "numeric" | "email" | "url"; required?: boolean; maxLength?: number;
}) {
  return (
    <Field label={label} hint={hint}>
      {(id, described) => <input id={id} aria-describedby={described} className="dr-input" value={value} onChange={(e) => set(e.target.value)} {...rest} />}
    </Field>
  );
}

export function Choice({ label, hint, value, set, disabled, options }: {
  label: string; hint?: string; value: string; set: (value: string) => void; disabled?: boolean; options: [string, string][];
}) {
  return (
    <Field label={label} hint={hint}>
      {(id, described) => (
        <select id={id} aria-describedby={described} className="dr-input" value={value} disabled={disabled} onChange={(e) => set(e.target.value)}>
          {options.map(([key, text]) => <option key={key} value={key}>{text}</option>)}
        </select>
      )}
    </Field>
  );
}

export function Check({ label, on, set, disabled }: { label: ReactNode; on: boolean; set: (on: boolean) => void; disabled?: boolean }) {
  return (
    <label className="reach-confirm">
      <input type="checkbox" checked={on} disabled={disabled} onChange={(e) => set(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="reach-values">
      {rows.map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}
    </dl>
  );
}

/** Something that cannot be taken back is done in two steps on the same spot. */
export function Sure({ label, question, disabled, danger = true, run }: { label: string; question: string; disabled?: boolean; danger?: boolean; run: () => void }) {
  const [open, setOpen] = useState(false);
  if (!open) return <Button variant="secondary" disabled={disabled} onClick={() => setOpen(true)}>{label}</Button>;
  return (
    <div className="reach-stack" role="group" aria-label={label}>
      <p>{question}</p>
      <div className="reach-actions">
        <Button variant={danger ? "danger" : "primary"} disabled={disabled} onClick={() => { setOpen(false); run(); }}>{label}</Button>
        <Button variant="secondary" onClick={() => setOpen(false)}>Cancel</Button>
      </div>
    </div>
  );
}

export const submitted = (run: () => void) => (event: FormEvent) => { event.preventDefault(); run(); };

/** Gives the person a file the server sent as text. */
export function save(name: string, data: string) {
  const bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}
