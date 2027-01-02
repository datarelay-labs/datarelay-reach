import { useState } from "react";
import { Alert, Button } from "@datarelay-labs/foundation";
import { isStale, write } from "./api";
import { Check, Panel, Text, Told, useArea, useWork } from "./parts";
import { clock } from "./time";

type Value = number | boolean;
type Setting = { key: string; label: string; unit: "switch" | "count" | "ms" | "s" | "h" | "bytes"; value: Value; without: Value; least: number; most: number; source: string };
type Values = Record<string, Value>;
type Policy = { generation: number; work: Values; files: Values; desktop: Values & { targets?: Record<string, Values> } };
type State = {
  generation: number; policy: Policy; unreadable: boolean; available: boolean; open_desktops: number; unknown_until?: number | null;
  work: Setting[]; desktop: Setting[]; files: Setting[];
  targets: { id: string; alias: string; settings: Setting[] }[];
  holds: { id: string; alias: string; members: string[]; why: string; until: number; pending: boolean }[];
};
/** What was decided on this page: a value, or nothing any more. The rest of the settings is not touched by it. */
type Edit = { place: string; key: string; value?: Value };
type Review = { changes: { place: string; name: string; before: string; after: string; default: boolean }[]; risks: { id: string; text: string; scope: string }[] };

/** People write times in minutes and sizes in MiB; the record has milliseconds, seconds and bytes. */
const STEP = { switch: 1, count: 1, ms: 60_000, s: 60, h: 1, bytes: 1 << 20 };
const NAME = { switch: "", count: "", ms: "minutes", s: "minutes", h: "hours", bytes: "MiB" };

function told({ unit }: Setting, value: Value): string {
  if (typeof value === "boolean") return value ? "on" : "off";
  if (unit === "count") return String(value);
  if (unit === "bytes") return value % (1 << 30) === 0 ? `${value / (1 << 30)} GiB` : `${value / (1 << 20)} MiB`;
  const minutes = unit === "h" ? value * 60 : value / STEP[unit];
  const [amount, name] = minutes % 1440 === 0 ? [minutes / 1440, "day"] : minutes % 60 === 0 ? [minutes / 60, "hour"] : [minutes, "minute"];
  return `${amount} ${name}${amount === 1 ? "" : "s"}`;
}

const shared = (place: string): place is "work" | "files" | "desktop" => place === "work" || place === "files" || place === "desktop";

/** The settings the server has now, with what was decided here. Somebody else's change of another setting stays. */
function edited(policy: Policy, edits: Edit[]): Policy {
  const next = structuredClone({ ...policy, work: policy.work ?? {}, files: policy.files ?? {}, desktop: policy.desktop ?? {} });
  for (const { place, key, value } of edits) {
    const values = (shared(place) ? next[place] : ((next.desktop.targets ??= {})[place] ??= {})) as Values;
    if (value === undefined) delete values[key];
    else values[key] = value;
    if (!shared(place) && !Object.keys(values).length) delete next.desktop.targets![place];
  }
  return next;
}

const SESSIONS = ["idle_ms", "lifetime_ms"], ACCOUNT = ["max_failures", "window_s", "locked_hold_s"], PERSON = ["max_submissions", "member_window_s"];

export function Operation() {
  const { state, error, load } = useArea<State>("operating");
  const { busy, said, setSaid, work } = useWork();
  const [edits, setEdits] = useState<Edit[]>([]);
  // What the next step would do: a change of the settings, or one account that may try again.
  const [review, setReview] = useState<Review & { hold?: string; generation: number }>();
  const [accepted, setAccepted] = useState<string[]>([]);
  const time = clock();
  if (!state) return <p role={error ? "alert" : "status"}>{error || "Loading the settings…"}</p>;
  const policy = edited(state.policy, edits);
  const decided = (place: string) => (shared(place) ? policy[place] : policy.desktop.targets?.[place] ?? {}) as Values;

  function edit(place: string, key: string, value?: Value, without?: Value) {
    const others = edits.filter((one) => one.place !== place || one.key !== key);
    const before = edited(state!.policy, []), had = (shared(place) ? before[place] : before.desktop.targets?.[place] ?? {}) as Values;
    // What is as it was is no change of this page, and must not undo what somebody else decides meanwhile. A number that is
    // typed is a decision, even the installed one: it then holds for every desktop. "Use … again" takes it back.
    setEdits(had[key] === value || (had[key] === undefined && value === without) ? others : [...others, { place, key, value }]);
    setReview(undefined);
    setSaid(null);
  }

  function step(done: boolean, hold?: string) {
    void work(async () => {
      try {
        const result = await write<Review>(`operating/${done ? (hold ? "release" : "save") : "preview"}`,
          { expected: done ? review!.generation : state!.generation, ...(hold ? { hold } : { policy }), ...(done ? { accepted } : {}) });
        setAccepted([]);
        if (!done) {
          setReview({ ...result, hold, generation: state!.generation });
          return;
        }
        setReview(undefined);
        if (!hold) setEdits([]);
        await load();
        return { tone: "success", text: hold ? "The account may try again." : "Saved. It holds from now on." };
      } catch (cause) {
        setReview(undefined);
        setAccepted([]);
        // Somebody else saved meanwhile: what was decided here stays, on top of the newer settings, and is looked at once more.
        if (isStale(cause)) await load();
        throw cause;
      }
    });
  }

  function row(place: string, setting: Setting) {
    const own = decided(place), here = setting.key in own;
    // What is decided on this page for all desktops, saved or not, holds for the one that has nothing of its own.
    const without = shared(place) ? setting.without : policy.desktop[setting.key] as Value ?? setting.without;
    const value = here ? own[setting.key] : without;
    if (typeof value === "boolean") return <Check key={setting.key} label={setting.label} on={value} disabled={busy} set={(on) => edit(place, setting.key, on, without)} />;
    const step = STEP[setting.unit], limits = `${told(setting, setting.least)} to ${told(setting, setting.most)}`;
    return (
      <div className="reach-stack" key={setting.key}>
        <Text label={setting.label + (NAME[setting.unit] ? ` (${NAME[setting.unit]})` : "")} inputMode="numeric" maxLength={9} disabled={busy}
          value={value ? String(Math.round((value / step) * 100) / 100) : ""}
          hint={`${here ? `${told(setting, value)}, decided here. ` : `${told(setting, value)}, ${shared(place) || without !== (policy.desktop[setting.key] ?? state!.desktop.find((one) => one.key === setting.key)?.without) ? "as installed" : "as for all desktops"}. `}Allowed: ${limits}.`}
          set={(text) => { if (/^\d*$/.test(text)) edit(place, setting.key, Number(text) * step); }} />
        {here && <div className="reach-actions"><Button variant="secondary" disabled={busy} aria-label={`${setting.label}: use ${told(setting, without)} again`} onClick={() => edit(place, setting.key)}>Use {told(setting, without)} again</Button></div>}
      </div>
    );
  }
  const rows = (place: string, settings: Setting[], keys?: string[]) =>
    (keys ? keys.map((key) => settings.find((one) => one.key === key)).filter((one): one is Setting => Boolean(one)) : settings).map((one) => row(place, one));

  return (
    <>
      <Told said={said} />
      {error && <p role="alert">{error}</p>}
      {state.unreadable && (
        <Alert tone="critical" title="The settings cannot be read">
          <p>What was decided here before is damaged. Remote Desktop is off until you save this page again; everything else goes on as installed.</p>
        </Alert>
      )}
      <Panel title="Remote Desktop" intro="Everything here holds at once, without a restart. Browsers, Native API and AI connections are not touched.">
        {!state.available ? <p>This server was started without the program for Remote Desktop. The installer adds it: run <code>reach-install</code> with this release again.</p> : (
          <>
            {rows("desktop", state.desktop, ["enabled"])}
            <p className="reach-meta">{state.open_desktops ? `${state.open_desktops} open now.` : "None is open now."} Turned off, nobody can open a desktop and open ones end. Registered desktops, networks and rights stay.</p>
            <h3>How long a desktop stays open</h3>
            <p className="reach-meta">Whoever comes back later signs in to Windows again. To watch a desktop does not keep it open.</p>
            {rows("desktop", state.desktop, SESSIONS)}
            <h3>Protection of Windows accounts</h3>
            <p className="reach-meta">Reach stops sending passwords for an account before Windows locks it. Failed sign-ins are counted per Windows account, for everybody who uses it and on all desktops; an account that exists on one computer only is counted there.</p>
            {rows("desktop", state.desktop, ACCOUNT)}
            <h3>Sign-ins per person</h3>
            <p className="reach-meta">Counted for each person alone. Nobody else is held up.</p>
            {rows("desktop", state.desktop, PERSON)}
            {state.targets.length > 0 && <h3>Single desktops</h3>}
            {state.targets.map((target) => (
              <details key={target.id}>
                <summary>{target.alias}{Object.keys(decided(target.id)).length ? " (has settings of its own)" : ""}</summary>
                <div className="reach-stack">{rows(target.id, target.settings, [...SESSIONS, ...ACCOUNT])}</div>
              </details>
            ))}
          </>
        )}
      </Panel>
      {state.available && (
        <Panel title="Accounts that wait" intro="Windows accounts for which no password is sent at the moment. Reach keeps no account names, so it shows who tried last.">
          {state.unknown_until && <Alert tone="warning" title="Nobody can sign in to a desktop yet"><p>The record of failed sign-ins was lost, so Reach cannot know what Windows has counted. It waits once, until {time(state.unknown_until)}.</p></Alert>}
          {!state.holds.length && !state.unknown_until && <p>None.</p>}
          <ul className="reach-list">
            {state.holds.map((hold) => (
              <li className="reach-line" key={hold.id + hold.alias}>
                <div className="reach-grow">
                  <div className="reach-label">{hold.alias}</div>
                  <div className="reach-meta">{hold.members.join(", ")} · {hold.why === "locked" ? "Windows says the account is locked" : "too many failed sign-ins"} · until {time(hold.until)}</div>
                </div>
                <Button variant="secondary" disabled={busy || hold.pending} onClick={() => step(false, hold.id)}>Let it try again…</Button>
              </li>
            ))}
          </ul>
          <div className="reach-actions"><Button variant="secondary" disabled={busy} onClick={() => { setReview(undefined); setAccepted([]); void load(); }}>Refresh</Button></div>
        </Panel>
      )}
      <Panel title="Work and browsers" intro="A smaller number closes nothing that is open. The next one is refused until there is room.">{rows("work", state.work)}</Panel>
      <Panel title="Files and backups" intro="A smaller size deletes nothing. What is there stays until its own time, and new files are refused until there is room. One person may have at most half of what everybody has.">{rows("files", state.files)}</Panel>
      <Panel title="Save">
        {!review && <>
          <p>{edits.length ? "Nothing is changed yet. The next step shows what would be." : "Nothing was changed on this page."}</p>
          <div className="reach-actions">
            <Button disabled={busy || (!edits.length && !state.unreadable)} onClick={() => step(false)}>Show what changes</Button>
            <Button variant="secondary" disabled={busy || !edits.length} onClick={() => { setEdits([]); setSaid(null); }}>Discard</Button>
          </div>
        </>}
        {review && (
          <div className="reach-stack" role="group" aria-label="What changes">
            {review.changes.length > 0 && <ul>{review.changes.map((change) => <li key={change.place + change.name}>{change.place}: {change.name} <strong>{change.after}</strong> instead of {change.before}{change.default ? ", as installed" : ""}</li>)}</ul>}
            {!review.changes.length && !review.hold && <p>{state.unreadable ? "The settings begin anew, as installed." : "Nothing is different from what holds now."}</p>}
            {review.risks.map((risk) => <Check key={risk.id} disabled={busy} on={accepted.includes(risk.id)} label={<>{risk.text} <span className="reach-meta">{risk.scope}</span></>}
              set={(on) => setAccepted(on ? [...accepted, risk.id] : accepted.filter((id) => id !== risk.id))} />)}
            <div className="reach-actions">
              <Button disabled={busy || accepted.length !== review.risks.length || (!review.changes.length && !review.hold && !state.unreadable)} onClick={() => step(true, review.hold)}>{review.hold ? "Let it try again" : "Save"}</Button>
              <Button variant="secondary" disabled={busy} onClick={() => { setReview(undefined); setAccepted([]); }}>Back</Button>
            </div>
          </div>
        )}
      </Panel>
    </>
  );
}
