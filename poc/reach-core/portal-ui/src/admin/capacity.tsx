import {useEffect, useState} from "react";
import {Button} from "@datarelay-labs/foundation";
import {write} from "./api";
import {Facts, Panel, Text, Told, useArea, useWork} from "./parts";

const fields = {
  total: "Workers in total", browser_floor: "Reserved for browsers", desktop_floor: "Reserved for desktops",
  personal: "Workers per person", personal_desktops: "Desktops per person", places: "Waiting places per person",
};
type Policy = Record<keyof typeof fields, number> & {generation: number};
type Line = {held: Record<string, number>; waiting: {person:string; place:number; wait_ms:number; reason:string}[]};
type Report = {policy:Policy; used:number; browser:Line; desktop:Line; last_reason:string|null; refused:number;
  usage:null|{available:number; rss:number; files:number; spool:number}; minimum_free:number; max_rss:number; max_files:number; max_spool:number};

export function Capacity() {
  const {state, error, load} = useArea<Report>("capacity");
  const {busy, said, work} = useWork();
  const [draft, setDraft] = useState<Policy>();
  const [preview, setPreview] = useState(false);
  useEffect(() => {setDraft(state?.policy); setPreview(false);}, [state]);
  function change(save:boolean) {
    void work(async () => {
      if (!draft) return;
      const result = await write<Report>(save ? "capacity/save" : "capacity/preview", {expected:draft.generation, policy:draft});
      if (save) await load();
      else setPreview(true);
      return {tone:"success", text:save ? "Saved and applied." :
        `${result.used} running. ${Math.max(0, draft.total - result.used)} places left before floors and personal limits. Running sessions will continue.`};
    });
  }
  return <>
    <Told said={said}/>{error && <p role="alert">{error}</p>}
    {state && draft && <>
      <Panel title="Worker capacity" intro="The two reserves must fit in the total. A lower limit leaves running sessions alone.">
        <p>Generation {state.policy.generation} · {state.used} in use · {state.refused} refused · Last reason {state.last_reason ?? "none"}</p>
        <fieldset className="reach-field reach-stack" disabled={busy}>
          {(Object.keys(fields) as (keyof typeof fields)[]).map(key =>
            <Text key={key} label={fields[key]} inputMode="numeric" maxLength={2} value={String(draft[key])}
              set={value => {setPreview(false); setDraft({...draft,[key]:Number(value)});}}/>)}
          <Button onClick={() => change(false)}>Preview</Button>
          <Button disabled={!preview} onClick={() => change(true)}>Save</Button>
          <Button onClick={() => void load()}>Refresh</Button>
        </fieldset>
      </Panel>
      {(["browser","desktop"] as const).map(key => <Panel key={key} title={key === "browser" ? "Browsers" : "Desktops"}>
        <p>{Object.entries(state[key].held).map(([name,n]) => name+" × "+n).join(", ") || "None running"}</p>
        <ol>{state[key].waiting.map(w => <li key={w.place}>{w.person} · {(w.wait_ms/1000).toFixed(1)} s · {w.reason}</li>)}</ol>
        {!state[key].waiting.length && <p>Nobody waiting</p>}
      </Panel>)}
      <Panel title="Memory and files">{state.usage ? <Facts rows={[
        ["Available bytes", `${state.usage.available} (minimum ${state.minimum_free})`],
        ["Resident bytes", `${state.usage.rss} / ${state.max_rss}`],
        ["Open files", `${state.usage.files} / ${state.max_files}`],
        ["Spool bytes", `${state.usage.spool} / ${state.max_spool}`],
      ]}/> : <p>usage_unavailable</p>}</Panel>
    </>}
  </>;
}
