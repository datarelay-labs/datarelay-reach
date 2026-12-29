import { useEffect, useId, useState } from "react";
import { Button, Card } from "@datarelay-labs/foundation";
import { barred, Lost, words, write, type Barred } from "../admin/api";
import { Check, Field, submitted, Text, Told, useArea, useWork } from "../admin/parts";
import { ACCESS, applicationDraft, keepApplication } from "./applicationDraft";
import { AddDesktop, DESKTOP_KIND } from "./desktops";

type Kind = "web" | "dp" | "rdp";
type Entry = { kind: "web" | "dp"; address: string; account: string; name: string };
type Line = { text: string; said?: string; done?: boolean };
/** More than this at once is a list to look through first. */
const AT_ONCE = 200;

const TYPES: { kind: Kind; section: string; label: string; text: string }[] = [
  { kind: "web", section: "Web application", label: "Web application", text: "Any site or console you open at an https:// address." },
  { kind: "dp", section: "DP", label: "Stellar Cyber DP", text: "The DP you investigate in. One sign-in serves the browser and Native API." },
  { kind: "rdp", section: "Remote Desktop", label: DESKTOP_KIND, text: "A Windows computer. You sign in to it in Reach, and hand it to your AI client when you want to." },
];
const register = (entry: Entry) => write<{ id: string; name: string }>("applications/add", entry);
const show = (id: string) => location.assign(`/native-login/member/?app=${encodeURIComponent(id)}`);

type Former = Entry & { group: string };
const same = (row: Former) => `${row.kind} ${row.address} ${row.account}`;

/** What the person registered in a group they left. Nothing is taken over unasked, and a sign-in never is. */
function FromBefore() {
  const { state, load } = useArea<{ applications: Former[] }>("former-applications");
  const [left, setLeft] = useState<string[]>([]);
  const { busy, said, work } = useWork();
  const rows = state?.applications ?? [];
  const chosen = rows.filter((row) => !left.includes(same(row)));
  const add = () => work(async () => {
    const failed: string[] = [];
    for (const { group: _, ...entry } of chosen) {
      try { await register(entry); } catch (cause) {
        failed.push(`${entry.name}: ${words(cause)}`);
        if (cause instanceof Lost) break;
      }
    }
    if (!failed.length) return location.assign("/native-login/member/");
    await load();
    return { tone: "warning", text: `Not added: ${failed.join(" ")}` };
  });
  if (!rows.length && !said) return null;
  return (
    <section className="reach-stack" aria-label="From your former group">
      <h3>From {[...new Set(rows.map((row) => row.group))].join(", ") || "your former group"}</h3>
      <Told said={said} />
      {rows.length > 0 && <>
        <p>You registered these there. Add them here again; you sign in to each anew.</p>
        {rows.map((row) => <Check key={same(row)} label={<>{row.name} <span className="reach-meta">{row.address}{row.account && `, ${row.account}`}</span></>} disabled={busy}
          on={!left.includes(same(row))} set={(on) => setLeft(on ? left.filter((key) => key !== same(row)) : [...left, same(row)])} />)}
        <div className="reach-actions"><Button variant="secondary" disabled={busy || !chosen.length} onClick={() => void add()}>{busy ? "Adding…" : `Add ${chosen.length} here`}</Button></div>
      </>}
    </section>
  );
}

/** The one place where an application is added: its type first, then only what that type needs. */
export function AddApplication({ kinds, first, cancel }: { kinds: string[]; first?: Kind; cancel: () => void }) {
  const types = TYPES.filter((type) => kinds.includes(type.section));
  // Somebody who comes back from allowing it finds what they had entered.
  const [before] = useState(applicationDraft);
  useEffect(() => { if (before) keepApplication(null); }, []);
  const [kind, setKind] = useState<Kind>(types.find((type) => type.kind === (first ?? before?.kind))?.kind ?? types[0]?.kind ?? "web");
  const [several, setSeveral] = useState(false);
  const [address, setAddress] = useState(before?.address ?? "");
  const [account, setAccount] = useState(before?.account ?? "");
  const [name, setName] = useState(before?.name ?? "");
  /** What an administrator can allow, when only that is in the way. */
  const [blocked, setBlocked] = useState<Barred | null>(null);
  const { busy, said, work } = useWork();
  const group = useId();
  const add = () => work(async () => {
    setBlocked(null);
    try {
      show((await register({ kind: kind === "dp" ? "dp" : "web", address, account: kind === "dp" ? account : "", name })).id);
    } catch (cause) {
      setBlocked(barred(cause));
      throw cause;
    }
  });
  const allow = (what: Barred) => {
    keepApplication({ ...what, kind, address, account, name });
    location.assign(ACCESS);
  };
  return (
    <Card>
      <div className="reach-stack">
        <h2>{several ? "Add several applications" : "Add application"}</h2>
        {several ? <Several back={() => setSeveral(false)} /> : (
          <>
            <fieldset className="reach-choices">
              <legend>Type</legend>
              {types.map((type) => (
                <label key={type.kind} className="reach-choice">
                  <input type="radio" name={group} value={type.kind} checked={kind === type.kind} disabled={busy} onChange={() => setKind(type.kind)} />
                  <span><strong>{type.label}</strong><span className="reach-meta">{type.text}</span></span>
                </label>
              ))}
            </fieldset>
            {kind === "rdp" ? <AddDesktop cancel={cancel} /> : (
              <form className="reach-stack" aria-label="Add application" onSubmit={submitted(() => void add())}>
                <Told said={said} />
                {blocked && <div className="reach-actions"><Button type="button" disabled={busy} onClick={() => allow(blocked)}>{blocked.part === "CERTIFICATE_OUTSIDE" ? "Look at the certificate" : blocked.part === "NAME_OUTSIDE" ? "Allow this name" : "Allow this network"}</Button><span className="reach-meta">What you entered is kept, and you come back here.</span></div>}
                <Text label={kind === "dp" ? "DP address" : "Address"} hint={kind === "dp" ? "Such as https://dp.example.com" : "Such as https://app.example.com. What comes after the host is left out."}
                  value={address} set={(value) => { setAddress(value); setBlocked(null); }} maxLength={300} required disabled={busy} inputMode="url" />
                {kind === "dp" && <Text label="Your account on the DP" hint="The name you sign in with there. You enter its password on the DP's own page, never here." value={account} set={setAccount} maxLength={256} required disabled={busy} />}
                <Text label="Name (optional)" hint="How it is listed. Without one, it is its address." value={name} set={setName} maxLength={300} disabled={busy} />
                <div className="reach-actions">
                  <Button type="submit" disabled={busy}>{busy ? "Checking the address…" : "Add application"}</Button>
                  <Button type="button" variant="secondary" disabled={busy} onClick={cancel}>Cancel</Button>
                </div>
                <FromBefore />
                <div className="reach-line">
                  <span className="reach-meta">A list to bring in?</span>
                  <Button type="button" variant="secondary" disabled={busy} onClick={() => setSeveral(true)}>Add several at once</Button>
                </div>
              </form>
            )}
          </>
        )}
      </div>
    </Card>
  );
}

/** One line is one application. Each is added by itself, so a wrong one does not hold up the rest. */
function Several({ back }: { back: () => void }) {
  const [text, setText] = useState("");
  const [lines, setLines] = useState<Line[]>([]);
  const { busy, said, work } = useWork();
  const add = () => work(async () => {
    const asked = text.split("\n").map((line) => line.trim()).filter(Boolean);
    if (asked.length > AT_ONCE) return { tone: "critical", text: `These are ${asked.length} lines. Add at most ${AT_ONCE} at a time. Nothing was added.` };
    const seen: Line[] = asked.map((line) => ({ text: line }));
    let tried = 0;
    setLines([...seen]);
    for (const line of seen) {
      const [address = "", account = "", ...rest] = line.text.split(/\s+/);
      tried += 1;
      try {
        if (rest.length) throw new Error("A line has an address, and for a DP your account after a space.");
        const { name } = await register({ kind: account ? "dp" : "web", address, account, name: "" });
        line.said = `Added as ${name}`;
        line.done = true;
      } catch (cause) {
        line.said = words(cause);
        // Without an answer the next ones would get none either. They stay as they are.
        if (cause instanceof Lost) break;
      }
      setLines([...seen]);
    }
    for (const line of seen.slice(tried)) line.said = "Not tried";
    setLines([...seen]);
    // What was added is not asked for again.
    setText(seen.filter((line) => !line.done).map((line) => line.text).join("\n"));
    const done = seen.filter((line) => line.done).length;
    return done === seen.length ? { tone: "success", text: `All ${done} were added.` } : { tone: "warning", text: `${done} of ${seen.length} were added${tried < seen.length ? `, and ${seen.length - tried} were not tried` : ""}. The others are still in the field, with the reason below.` };
  });
  return (
    <form className="reach-stack" aria-label="Add several applications" onSubmit={submitted(() => void add())}>
      <Told said={said} />
      <Field label="One application per line" hint="A web application: its address. A Stellar Cyber DP: its address, a space, and your account there.">
        {(id, hint) => <textarea id={id} aria-describedby={hint} className="dr-input" rows={6} required disabled={busy} value={text} onChange={(event) => setText(event.target.value)}
          placeholder={"https://app.example.com\nhttps://dp.example.com jane.doe"} />}
      </Field>
      {lines.length > 0 && <ul className="reach-plain" aria-label="What came of it">{lines.map((line, i) => <li key={i}><strong>{line.text}</strong> · {line.said ?? "waiting…"}</li>)}</ul>}
      <div className="reach-actions">
        <Button type="submit" disabled={busy || !text.trim()}>Add all</Button>
        {lines.some((line) => line.done)
          ? <Button type="button" variant="secondary" disabled={busy} onClick={() => location.assign("/native-login/member/")}>Show my applications</Button>
          : <Button type="button" variant="secondary" disabled={busy} onClick={back}>Back</Button>}
      </div>
    </form>
  );
}
