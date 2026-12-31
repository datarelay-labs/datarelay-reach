import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Button } from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Panel, Told, useWork } from "./parts";
import { describe, search, type Zone } from "./zones";

const SHOWN = 40;
/** The first choice of a person's own timezone: to have none, and see what the system shows. */
const system = (zone: string): Zone => ({ id: "", place: `System default (${zone})`, offset: describe(zone).offset });

/** One field to find and choose a timezone. What is chosen stands above it and is never one of the results. */
export function ZonePicker({ label, value, fallback, set, disabled }: {
  label: string; value: string; fallback?: string; set: (zone: string) => void; disabled?: boolean;
}) {
  const id = useId();
  const [typed, setTyped] = useState("");
  const [open, setOpen] = useState(false);
  const [at, setAt] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  const found = useMemo(() => {
    const zones = open ? search(typed) : [];
    // It is found by its own words too, and stands first as long as nothing is looked for.
    const asked = !typed.trim() || "system default".includes(typed.trim().toLowerCase());
    return open && fallback && asked ? [system(fallback), ...zones] : zones;
  }, [typed, open, fallback]);
  const shown = found.slice(0, SHOWN);
  const now = describe(value || fallback || "UTC");
  useEffect(() => { document.getElementById(`${id}-${at}`)?.scrollIntoView({ block: "nearest" }); }, [at, id]);
  function choose(zone: Zone | undefined) {
    if (!zone) return;
    set(zone.id);
    setTyped("");
    setOpen(false);
  }
  function key(event: KeyboardEvent) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!open) return setOpen(true);
      const step = event.key === "ArrowDown" ? 1 : -1;
      setAt((n) => Math.min(Math.max(n + step, 0), Math.max(shown.length - 1, 0)));
    } else if (event.key === "Enter" && open) {
      event.preventDefault();
      choose(shown[at]);
    } else if (event.key === "Escape" && open) {
      event.preventDefault();
      setTyped("");
      setOpen(false);
    }
  }
  return (
    <div className="dr-field reach-zone" ref={box} onBlur={(event) => { if (!box.current?.contains(event.relatedTarget)) setOpen(false); }}>
      <label className="dr-field__label" htmlFor={id}>{label}</label>
      <div className="reach-field" data-testid="chosen-zone">
        <strong>{value ? now.id : `System default (${now.id})`}</strong>
        <div className="reach-meta">{[now.place, now.offset, now.time].filter(Boolean).join(" · ")}</div>
      </div>
      <input id={id} className="dr-input" type="search" role="combobox" autoComplete="off" spellCheck={false} disabled={disabled}
        aria-expanded={open} aria-controls={id + "-list"} aria-autocomplete="list" aria-activedescendant={open && shown[at] ? `${id}-${at}` : undefined}
        placeholder="Search a city, a country or an ID, such as Tokyo, Japan or Asia/Tokyo"
        value={typed} onFocus={() => setOpen(true)} onClick={() => setOpen(true)} onKeyDown={key}
        onChange={(event) => { setTyped(event.target.value); setAt(0); setOpen(true); }} />
      <div role="status" className="reach-meta">{open && (found.length
        ? `${found.length} ${found.length === 1 ? "timezone matches" : "timezones match"}${found.length > SHOWN ? `, the first ${SHOWN} are listed` : ""}.`
        : `No timezone matches “${typed.trim()}”. Try a city, a country or an ID such as Asia/Tokyo. The choice above stays.`)}</div>
      {open && shown.length > 0 && (
        <ul id={id + "-list"} role="listbox" aria-label={label} className="reach-options">
          {shown.map((zone, i) => (
            <li key={zone.id || "system"} id={`${id}-${i}`} role="option" aria-selected={zone.id === value} data-active={i === at || undefined}
              onMouseDown={(event) => event.preventDefault()} onClick={() => choose(zone)}>
              <span>{zone.id || zone.place}{zone.id === value && " · chosen"}</span>
              <span className="reach-meta">{[zone.id && zone.place, zone.offset].filter(Boolean).join(" · ")}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The same for both timezones: choose, then save. A button that has nothing to do says why. */
function Save({ busy, changed, run }: { busy: boolean; changed: boolean; run: () => void }) {
  return (
    <div className="reach-actions">
      <Button disabled={busy || !changed} onClick={run}>Save</Button>
      {!changed && <span className="reach-meta">Saved. Choose another timezone to change it.</span>}
    </div>
  );
}

type Zones = { resolvedTimezone: string; userTimezone: string | null; platformDefaultTimezone: string };
type State = { revision: string; value: Zones };

export function Timezone({ admin }: { admin: Admin }) {
  const [state, setState] = useState<State | null>(null);
  const [mine, setMine] = useState("");
  const [all, setAll] = useState("UTC");
  const { busy, said, work } = useWork();
  function take(next: State) {
    setState(next);
    setMine(next.value.userTimezone ?? "");
    setAll(next.value.platformDefaultTimezone);
  }
  useEffect(() => { void work(async () => take(await read<State>("timezone"))); }, []);
  const save = (scope: "personal" | "platform") => work(async () => {
    // Choosing a timezone is the person's own; a page that is a little older is no reason to refuse it.
    const now = await read<State>("timezone");
    const zone = scope === "personal" ? mine || null : all;
    const next = await write<State>("timezone", { scope, timezone: zone, expectedRevision: now.revision });
    // The other field may hold a choice that is not saved yet.
    setState(next);
    return { tone: "success", text: scope === "personal"
      ? `Your times are shown in ${next.value.resolvedTimezone} now, on every page.`
      : `${next.value.platformDefaultTimezone} is what everybody sees who chose no timezone of their own.` };
  });
  const server = state?.value.platformDefaultTimezone;
  return (
    <>
      <Told said={said} />
      {state && (
        <Panel title="Your timezone" intro="How Reach shows times to you, on every page. What it stores and what your AI clients get stays in UTC.">
          <p role="status">Times are shown in <strong>{state.value.resolvedTimezone}</strong> now, {state.value.userTimezone ? "your own choice" : "the system default"}.</p>
          <ZonePicker label="Your timezone" value={mine} fallback={server} set={setMine} disabled={busy} />
          <Save busy={busy} changed={mine !== (state.value.userTimezone ?? "")} run={() => void save("personal")} />
        </Panel>
      )}
      {state && admin.authority === "server" && (
        <Panel title="System timezone" intro="For everybody who has not chosen one of their own.">
          <ZonePicker label="System timezone" value={all} set={setAll} disabled={busy} />
          <Save busy={busy} changed={all !== server} run={() => void save("platform")} />
        </Panel>
      )}
    </>
  );
}
