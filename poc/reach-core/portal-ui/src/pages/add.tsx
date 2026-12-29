import { useId, useState } from "react";
import { Button, Card } from "@datarelay-labs/foundation";
import { Lost, words, write } from "../admin/api";
import { Field, submitted, Text, Told, useWork } from "../admin/parts";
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

/** The one place where an application is added: its type first, then only what that type needs. */
export function AddApplication({ kinds, first, cancel }: { kinds: string[]; first?: Kind; cancel: () => void }) {
  const types = TYPES.filter((type) => kinds.includes(type.section));
  const [kind, setKind] = useState<Kind>(types.find((type) => type.kind === first)?.kind ?? types[0]?.kind ?? "web");
  const [several, setSeveral] = useState(false);
  const [address, setAddress] = useState("");
  const [account, setAccount] = useState("");
  const [name, setName] = useState("");
  const { busy, said, work } = useWork();
  const group = useId();
  const add = () => work(async () => show((await register({ kind: kind === "dp" ? "dp" : "web", address, account: kind === "dp" ? account : "", name })).id));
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
                <Text label={kind === "dp" ? "DP address" : "Address"} hint={kind === "dp" ? "Such as https://dp.example.com" : "Such as https://app.example.com. What comes after the host is left out."}
                  value={address} set={setAddress} maxLength={300} required disabled={busy} inputMode="url" />
                {kind === "dp" && <Text label="Your account on the DP" hint="The name you sign in with there. You enter its password on the DP's own page, never here." value={account} set={setAccount} maxLength={256} required disabled={busy} />}
                <Text label="Name (optional)" hint="How it is listed. Without one, it is its address." value={name} set={setName} maxLength={300} disabled={busy} />
                <div className="reach-actions">
                  <Button type="submit" disabled={busy}>{busy ? "Checking the address…" : "Add application"}</Button>
                  <Button type="button" variant="secondary" disabled={busy} onClick={cancel}>Cancel</Button>
                </div>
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
