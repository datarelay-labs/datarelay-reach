import {useState} from "react";
import {Button} from "@datarelay-labs/foundation";
import {isStale, write} from "./api";
import {Panel, Text, Told, useArea, useWork} from "./parts";

type Value = number | boolean;
type Fields = Record<string,{value:Value; default:Value; source:string; least:number; most:number}>;
type Values = Record<string,Value>;
type Policy = {generation:number; work:Values; desktop:Values & {targets?:Record<string,Values>}};
type Report = {generation:number; policy:Policy; available:boolean; reason:string; work:Fields; desktop:Fields;
  targets:{id:string; alias:string; settings:Fields}[];
  holds:{id:string; alias:string; members:string[]; why:string; until:number; pending:boolean}[]};
type Review = {changes:{name:string; before:Value|string; after:Value|string; from?:string; to?:string}[];
  risks:{id:string; text:string; scope:string}[]};
const labels:Record<string,string> = {
  enabled:"Remote Desktop enabled", idle_ms:"Idle time", lifetime_ms:"Session lifetime", max_age_ms:"Age of a saved sign-in",
  work_idle_ms:"Work idle time", work_sessions:"Open Works per person", member_sites:"Application browsers per Work",
  max_grants_per_member:"AI connections per person", native_uncertain_per_person:"Changes with unknown outcomes per person",
  max_submissions:"Sign-ins per person", member_window_s:"Sign-in window per person", max_failures:"Failures per Windows account",
  window_s:"Failure window", locked_hold_s:"Wait after Windows locks an account",
};

export function Operation() {
  const {state,error,load}=useArea<Report>("operating");
  const {busy,said,work}=useWork();
  const [draft,setDraft]=useState<Policy>();
  const [review,setReview]=useState<Review>();
  const [hold,setHold]=useState<string>();
  const [accepted,setAccepted]=useState<string[]>([]);
  const policy=draft ?? state?.policy;
  if (!state || !policy) return <p role="status">{error || "Loading settings…"}</p>;
  function change(save:boolean,id?:string) {
    void work(async()=>{
      setReview(undefined);
      const input={expected:policy!.generation,...(id?{hold:id}:{policy}),accepted:save?accepted:[]};
      try {
        const result=await write<Review>("operating/"+(save?(id?"release":"save"):"preview"),input);
        setAccepted([]);
        if (!save) {setHold(id); setReview(result); return;}
        if (!id) setDraft(undefined);
        await load();
        return {tone:"success",text:id?"Hold released.":"Saved and applied."};
      } catch (cause) {
        if (isStale(cause)) {
          const fresh=await load();
          if (fresh && draft) setDraft({...draft,generation:fresh.generation});
        }
        throw cause;
      }
    });
  }
  function fields(section:"work"|"desktop",data:Fields,target?:string) {
    return Object.entries(data).map(([key,f])=>{
      const value=(target?policy!.desktop.targets?.[target]:policy![section])?.[key] ?? f.value;
      const scale=key.endsWith("_ms")?1000:1;
      const seconds=scale===1000 || key.endsWith("_s");
      const label=(section==="work" && key==="idle_ms"?"Browser idle time":labels[key])+(seconds?" (seconds)":"");
      function edit(next?:Value){
        const copy=structuredClone(policy!);
        const values=target?((copy.desktop.targets??={})[target]??={}):copy[section];
        if(next===undefined) delete values[key]; else values[key]=next;
        if(target && !Object.keys(values).length) delete copy.desktop.targets![target];
        setDraft(copy); setReview(undefined);
      }
      const hint="Default "+(typeof f.default==="boolean"?(f.default?"on":"off"):f.default/scale)+" · Current source: "+f.source;
      return <div key={key} className="reach-stack">
        {typeof value==="boolean"?<><label><input type="checkbox" checked={value} onChange={e=>edit(e.target.checked)}/> {label}</label><small>{hint}</small></>:
        <Text label={label} hint={hint+" · "+f.least/scale+" to "+f.most/scale} inputMode="numeric"
          value={value?String(value/scale):""} set={v=>{if (/^\d*$/.test(v)) edit(Number(v)*scale);}}/>}
        <Button onClick={()=>edit()}>Use the default</Button>
      </div>;
    });
  }
  return <>
    <Told said={said}/>{error && <p role="alert">{error}</p>}
    <Panel title="Remote Desktop" intro="Sign-ins count per person. Failed passwords count per Windows account across people and desktops. A local account counts on its own desktop.">
      {!state.available?<p>{state.reason}</p>:<>
        <fieldset disabled={busy} className="reach-field reach-stack"><legend>Sessions and sign-ins</legend>{fields("desktop",state.desktop)}</fieldset>
        <p>A desktop override changes the session times or account protection for that desktop.</p>
        {state.targets.map(t=><details key={t.id}><summary>{t.alias}</summary><fieldset disabled={busy} className="reach-field reach-stack"><legend>{t.alias}</legend>{fields("desktop",t.settings,t.id)}</fieldset></details>)}
        <h3>Present holds</h3>{!state.holds.length && <p>No holds.</p>}
        {state.holds.map(h=><div key={h.id+h.alias}><p>{h.alias} · {h.members.join(", ")} · {h.why} until {new Date(h.until).toLocaleString()}</p>
          <Button disabled={busy || h.pending} onClick={()=>change(false,h.id)}>Review release</Button></div>)}
      </>}
    </Panel>
    <Panel title="Work and browsers"><fieldset className="reach-field reach-stack" disabled={busy}><legend>Limits per person and Work</legend>
      {fields("work",state.work)}
      <Button onClick={()=>change(false)}>Review changes</Button>
    </fieldset></Panel>
    {review && <Panel title="Review" intro="Check what will change before saving.">
      <ul>{review.changes.map((c,i)=><li key={i}>{c.name} · {String(c.before)} {c.from} → {String(c.after)} {c.to}</li>)}</ul>
      {review.risks.map(r=><p key={r.id}><label><input type="checkbox" checked={accepted.includes(r.id)}
        onChange={e=>setAccepted(e.target.checked?[...accepted,r.id]:accepted.filter(id=>id!==r.id))}/> {r.scope} · {r.text}</label></p>)}
      <Button disabled={busy || accepted.length!==review.risks.length || !review.changes.length} onClick={()=>change(true,hold)}>{hold?"Release hold":"Save"}</Button>
    </Panel>}
  </>;
}
