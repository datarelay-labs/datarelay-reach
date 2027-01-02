import { useEffect, useRef, useState } from "react";
import { Button } from "@datarelay-labs/foundation";
import { ItemList, ListRow } from "../ui";
import { isStale, write } from "./api";
import { Panel, submitted, Text, Told, useArea, useWork, type Said } from "./parts";
import { backTo, draft } from "../pages/desktopDraft";

type Network = { network: string; desktops: string[] };
type State = { networks: Network[]; outside: string[] };
type Impact = { desktops: string[]; sessions: number; review?: string };
type Done = Impact & { network: string; warning?: string | null };

/** How many computers a network has room for, where that says anything to a person. */
function room(network: string) {
  const [address = "", bits = ""] = network.split("/");
  const free = (address.includes(":") ? 128 : 32) - Number(bits);
  if (free === 0) return "One address";
  return free <= 32 ? `${(2 ** free).toLocaleString("en-US")} addresses` : "An IPv6 network";
}
const named = (names: string[]) => names.length > 5 ? `${names.slice(0, 5).join(", ")} and ${names.length - 5} more` : names.join(", ");
const sessions = (count: number) => (count === 1 ? "1 open desktop session" : `${count} open desktop sessions`);

/** What a change takes away, before it is made. */
function loses(impact: Impact) {
  const parts = [];
  const one = impact.desktops.length === 1;
  if (impact.desktops.length) parts.push(`${named(impact.desktops)} ${one ? "goes" : "go"} out of reach for everybody. ${one ? "It stays" : "They stay"} registered.`);
  if (impact.sessions) parts.push(`${sessions(impact.sessions)} ${impact.sessions === 1 ? "ends" : "end"}.`);
  return parts.length ? parts.join(" ") : "No registered desktop is affected.";
}
function came({ network, sessions: ended, warning }: Done, what: string): Said {
  return warning ? { tone: "warning", text: warning } : { tone: "success", text: `${network} ${what}${ended ? `, and ${sessions(ended)} ended` : ""}. It holds now; nothing was restarted.` };
}

type Asked = { of: string; kind: "change" | "remove"; to: string; impact?: Impact };

/** The networks Remote Desktop is allowed in. */
export function DesktopNetworks() {
  const { state, error, load } = useArea<State>("desktop-networks");
  const { busy, said, setSaid, work } = useWork();
  const [going] = useState(draft);
  const [network, setNetwork] = useState(going?.outside ?? "");
  const [asked, setAsked] = useState<Asked | null>(null);
  const [added, setAdded] = useState(false);
  const field = useRef<HTMLDivElement>(null);
  const editing = asked?.kind === "change" ? asked.of : "";
  useEffect(() => { if (editing) field.current?.querySelector("input")?.focus(); }, [editing]);

  const add = () => work(async () => {
    const done = await write<Done>("desktop-networks/add", { network });
    setNetwork("");
    setAdded(true);
    await load();
    return came(done, "is allowed");
  });
  const look = (next: Asked) => work(async () => {
    const impact = await write<Impact>(`desktop-networks/preview-${next.kind}`, next.kind === "change" ? { from: next.of, network: next.to } : { network: next.of });
    setAsked({ ...next, impact });
  });
  const make = (next: Asked) => work(async () => {
    // It is done only as it was shown here. When a session came or went meanwhile, it is shown again.
    const review = next.impact?.review;
    let done: Done;
    try {
      done = next.kind === "change"
        ? await write<Done>("desktop-networks/change", { from: next.of, network: next.to, review })
        : await write<Done>("desktop-networks/remove", { network: next.of, review });
    } catch (cause) {
      if (isStale(cause)) { setAsked({ of: next.of, kind: next.kind, to: next.to }); await load(); }
      throw cause;
    }
    setAsked(null);
    await load();
    return came(done, next.kind === "change" ? `is allowed instead of ${next.of}` : "is not allowed any more");
  });
  const begin = (next: Asked | null) => { setSaid(null); setAsked(next); };

  return (
    <>
      {going && (
        <section className="reach-stack" aria-label="Registering a desktop">
          <p>You were registering {going.name ? <strong>{going.name}</strong> : "a desktop"} at <strong>{going.host}</strong>. {added ? "Its network is allowed now, unless you entered another one." : "Allow its address or its network below, then go on."} What you entered is kept.</p>
          <div className="reach-actions">
            <Button variant={added ? "primary" : "secondary"} onClick={() => location.assign(backTo(going))}>{added ? "Go on with the desktop" : "Back to the desktop"}</Button>
          </div>
        </section>
      )}
      <Told said={said ?? (error ? { tone: "critical", text: error } : null)} />
      <Panel title="Allowed networks" intro="Reach connects to a desktop only when its address lies in one of these. A change holds at once for everybody, and nothing is restarted.">
        {!state ? !error && <div role="status">Looking up the desktops…</div> : (
          <>
            {!state.networks.length && <p>None. Reach does not connect to any desktop until you allow a network.</p>}
            <ItemList>{state.networks.map((row) => (
              <ListRow key={row.network} title={<span className="reach-address">{row.network}</span>}
                meta={`${room(row.network)} · ${row.desktops.length ? named(row.desktops) : "No registered desktop"}`}
                action={asked?.of !== row.network && (
                  <div className="reach-actions">
                    <Button variant="secondary" disabled={busy} aria-label={`Change ${row.network}`} onClick={() => begin({ of: row.network, kind: "change", to: row.network })}>Change</Button>
                    <Button variant="secondary" disabled={busy} aria-label={`Remove ${row.network}`} onClick={() => { begin(null); void look({ of: row.network, kind: "remove", to: "" }); }}>Remove</Button>
                  </div>
                )} />
            ))}</ItemList>
            {asked && (
              <form className="reach-stack" aria-label={`${asked.kind === "change" ? "Change" : "Remove"} ${asked.of}`}
                onSubmit={submitted(() => void (asked.impact ? make(asked) : look(asked)))}>
                {asked.kind === "change" && (
                  <div ref={field}>
                    <Text label={`New network instead of ${asked.of}`} value={asked.to} set={(to) => setAsked({ of: asked.of, kind: "change", to })} maxLength={64} required disabled={busy} />
                  </div>
                )}
                {asked.impact && <p role="status">{asked.kind === "remove" ? `If ${asked.of} is removed: ` : ""}{loses(asked.impact)}</p>}
                <div className="reach-actions">
                  <Button type="submit" disabled={busy} variant={asked.impact && (asked.kind === "remove" || asked.impact.desktops.length > 0) ? "danger" : "primary"}>
                    {busy ? "Working…" : asked.kind === "remove" && asked.impact ? "Remove network" : asked.impact ? "Change network" : "See what changes"}
                  </Button>
                  <Button type="button" variant="secondary" disabled={busy} onClick={() => begin(null)}>Cancel</Button>
                </div>
              </form>
            )}
            {state.outside.length > 0 && <p>Registered, but out of reach because no network here has {state.outside.length === 1 ? "its address" : "their addresses"}: <strong>{named(state.outside)}</strong>.</p>}
          </>
        )}
      </Panel>
      <Panel title="Allow a network" intro="Allow only what holds your desktops. Which desktops there are, and who may use them, is chosen elsewhere: a network alone gives nobody anything.">
        <form className="reach-stack" aria-label="Allow a network" onSubmit={submitted(() => void add())}>
          <Text label="Address or network" hint="One computer: 10.20.30.5. A network: 10.20.30.0/24." value={network} set={setNetwork} maxLength={64} required disabled={busy} />
          <div className="reach-actions"><Button type="submit" disabled={busy || !state}>{busy ? "Working…" : "Allow"}</Button></div>
        </form>
      </Panel>
    </>
  );
}
