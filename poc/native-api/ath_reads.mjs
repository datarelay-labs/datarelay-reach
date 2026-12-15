// Private ATH lifecycle read candidates. Do not merge into public discovery.
import {createNativeRegistry} from "./registry.mjs";
const object=(properties,required=Object.keys(properties))=>({type:"object",properties,required,additionalProperties:false});
const id={type:"string",pattern:"^[A-Za-z0-9_-]{1,128}$"};
const name={type:"string",minLength:1,maxLength:256};
const kind={enum:["manual","scheduled"]};
const time={type:"integer",minimum:1,maximum:Number.MAX_SAFE_INTEGER};
const status={enum:["success","failure","partial","skipped"]};
const stages=["schedule","check","input","condition","action"];
const stageSchema={...object(Object.fromEntries(stages.map(k=>[k,status])),[]),minProperties:1};
const summary=watcher=>object({id,name,...(watcher?{active:{type:"boolean"}}:{})});
const inventory=watcher=>object({items:{type:"array",maxItems:1000,items:summary(watcher)},completeness:{const:"unverified"}});
const spec=(operation_id,summary,parameters,data)=>({operation:{operation_id,summary,area:"detection",
 effect:"read",risk_class:"ordinary_read",native_auth_required:true},parameters,
 result_schema:object({status:{const:"OK"},data})});
export const athReadRegistry=createNativeRegistry([
 spec("query.saved.list","List scoped saved query summaries",object({}),inventory(false)),
 spec("query.saved.detail","Read scoped saved query summary",object({id}),summary(false)),
 spec("alert.watcher.list","List scoped ATH summaries",object({}),inventory(true)),
 spec("alert.watcher.detail","Read scoped ATH summary",object({id}),summary(true)),
 spec("ath.run.history","Read one observed manual or scheduled run",object({id,kind}),
  object({id,kind,start_ts:time,end_ts:time,stages:stageSchema}))
],[]);
const text=value=>typeof value==="string"&&Buffer.byteLength(value)<=256&&
 !/[\u0000-\u001f\u007f-\u009f]/u.test(value);
const row=value=>text(value.name);
const list=(_args,data)=>data.items.every(row)&&new Set(data.items.map(v=>v.id)).size===data.items.length;
const detail=(args,data)=>data.id===args.id&&row(data);
const rule=checkResult=>Object.freeze({checkInput:()=>true,checkResult});
export const athReadHandlers=Object.freeze({
 "query.saved.list":rule(list),
 "query.saved.detail":rule(detail),
 "alert.watcher.list":rule(list),
 "alert.watcher.detail":rule(detail),
 "ath.run.history":rule((args,data)=>data.id===args.id&&data.kind===args.kind&&data.end_ts>=data.start_ts)
});
