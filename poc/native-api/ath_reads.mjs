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
const watcherHandle={type:"string",pattern:"^[a-f0-9]{24}$"};
const selectedWatcherRow=object({id:watcherHandle,logical_id:{type:"string",pattern:"^[A-Za-z0-9][A-Za-z0-9 _-]{0,127}$"},name,
 active:{type:"boolean"},scope:{enum:["selected","shared"]},organization_evidence:{enum:["matched","not_returned"]}});
const selectedWatcherData=detail=>object({selected_tenant_id:id,items:{type:"array",minItems:detail?1:0,maxItems:detail?1:1000,items:selectedWatcherRow},
 coverage:{const:"explicit_assignment_projection"},completeness:{const:"unverified"},execution_authority:{const:"unverified"}});
const summary=watcher=>object({id,name,...(watcher?{active:{type:"boolean"}}:{})});
const inventory=watcher=>object({items:{type:"array",maxItems:1000,items:summary(watcher)},completeness:{const:"unverified"}});
const revision={type:"string",pattern:"^[a-f0-9]{64}$"};
const scalar={anyOf:[{type:"string",minLength:1,maxLength:256},{type:"boolean"},{type:"number",minimum:-Number.MAX_SAFE_INTEGER,maximum:Number.MAX_SAFE_INTEGER}]};
const leaf=object({field:name,type:{type:"string",minLength:1,maxLength:64},op:{type:"string",minLength:1,maxLength:64},value:{type:"array",maxItems:64,items:scalar}});
const branch=object({modifier:{const:"and"},conditions:{type:"array",minItems:1,maxItems:1024,items:leaf}});
const tree=object({modifier:{const:"or"},conditions:{type:"array",minItems:1,maxItems:128,items:branch}});
const spec=(operation_id,summary,parameters,data)=>({operation:{operation_id,summary,area:"detection",
 effect:"read",risk_class:"ordinary_read",native_auth_required:true},parameters,
 result_schema:object({status:{const:"OK"},data})});
const windowArgs={id,start:{type:"integer",minimum:0,maximum:Number.MAX_SAFE_INTEGER},end:time,query_revision:revision};
const previewData={id,window_start:windowArgs.start,window_end:time,reported_total:windowArgs.start,match_observed:{type:"boolean"},completeness:{const:"unverified"},query_revision:revision};
const impactRow=object({id,name,active:{type:"boolean"},query_id:id,definition_revision:revision});
const unresolvedRow=object({id,name,active:{type:"boolean"},reason:{enum:["not_observed","upstream_error"]}});
const impactData=object({id,query_revision:revision,inventory_count:{type:"integer",minimum:0,maximum:32},
 references:{type:"array",maxItems:32,items:impactRow},
 other_observed:{type:"array",maxItems:32,items:impactRow},
 unresolved:{type:"array",maxItems:32,items:unresolvedRow},completeness:{const:"unverified"}});
const definitionData=object({id,name,active:{type:"boolean"},query_id:id,interval_minutes:time,minimum_hits:time,
 definition_revision:revision,definition_kind:{const:"single_query_threshold_actionless"}});
const selectedLifecycleArgs=object({selected_tenant_id:id,id:watcherHandle,desired_active:{type:"boolean"},expected_revision:revision},
 ["selected_tenant_id","id","desired_active"]);
const selectedDefinitionBase={...selectedWatcherRow.properties,definition_revision:revision,query_ids:{type:"array",maxItems:16,uniqueItems:true,items:id}};
const shapeCount={type:"integer",minimum:0,maximum:64};
const actionConfigurationBase={interval_minutes:time,calculation_count:shapeCount,condition_count:shapeCount,
 action_count:{type:"integer",minimum:1,maximum:64},email_action_count:shapeCount,action_condition_count:shapeCount,
 total_hits_gte:{type:"array",maxItems:64,items:time},semantics:{const:"unverified"}};
const actionConfiguration={oneOf:[
 object({layout:{const:"shared_webhook_actions"},action_count:{type:"integer",minimum:1,maximum:64},
  webhook_action_count:shapeCount,universal_webhook_action_count:shapeCount,semantics:{const:"unverified"}}),
 object({layout:{const:"action_local_conditions"},default_definition:{type:"boolean"},...actionConfigurationBase}),
 object({layout:{const:"custom_alert_action_local"},default_definition:{enum:[false,"not_returned"]},...actionConfigurationBase,
  custom_alert:object({event_name:{type:"string",pattern:"^custom_[a-z0-9_]{1,121}$"},event_source:{const:"playbook"},
   event_combine:{type:"boolean"},event_fidelity:time,event_severity:time,deduplicate:{type:"boolean"},default_config:{type:"boolean"},
   time_window:{type:"string",pattern:"^[1-9][0-9]{0,14}m$"},add_to_incident:{type:"boolean"},whitelist_field_count:{const:0},
   condition_name:name,timezone:name})})]};
const selectedDefinition={oneOf:[
 object({...selectedDefinitionBase,definition_kind:{const:"single_query_threshold_actionless"},interval_minutes:time,minimum_hits:time}),
 object({...selectedDefinitionBase,definition_kind:{const:"unrecognized"},configuration_evidence:actionConfiguration},
 [...Object.keys(selectedDefinitionBase),"definition_kind"])]};
const selectedScope={selected_tenant_id:id,execution_authority:{const:"unverified"}};
const selectedSnapshot={...selectedScope,snapshot:{const:"non_atomic"},completeness:{const:"unverified"}};
const selectedLeaf=object({...leaf.properties,caseSensitive:{type:"boolean"}},Object.keys(leaf.properties));
const selectedBranch=object({...branch.properties,conditions:{...branch.properties.conditions,items:selectedLeaf}});
const selectedTree={oneOf:[object({...tree.properties,conditions:{...tree.properties.conditions,items:selectedBranch}}),selectedBranch]};
const selectedQueryDefinition=object({...selectedScope,id,name,scope:{enum:["selected","shared"]},
 conditions:selectedTree,definition_revision:revision,build_revision:revision,
 execution_shape:{enum:["bare_conditions","extended_definition"]},semantics:{const:"unverified"}});
const selectedReferences=object({...selectedSnapshot,definition:selectedDefinition});
const selectedQueryReview=object({...selectedSnapshot,query:selectedQueryDefinition,
 inventory_count:{type:"integer",minimum:0,maximum:32},
 references:{type:"array",maxItems:32,items:selectedDefinition},
 other_observed:{type:"array",maxItems:32,items:selectedDefinition},
 unresolved:{type:"array",maxItems:32,items:object({...selectedWatcherRow.properties,reason:{enum:["not_observed","upstream_error"]}})},
 preview:object({state:{const:"not_executed"},reason:{enum:["shared_definition","extended_definition","profile_unqualified","selected_wire_unverified"]},
  profile_revision:revision},["state","reason"])});
const counter={type:"integer",minimum:0,maximum:Number.MAX_SAFE_INTEGER};
const outcomeEvidence=object({hits:counter,emitted_events:counter,duration_ms:counter,terminal_skip:{enum:["no_hits","check_failed"]}},
 ["hits","emitted_events","duration_ms"]);
const selectedRunBase={kind,run_id_sha256:revision,config_token_sha256:revision,start_ts:time,end_ts:time,
 scope_evidence:{enum:["history_row_only","matched"]},stages:stageSchema};
const selectedRun=object({...selectedRunBase,outcome_evidence:outcomeEvidence},Object.keys(selectedRunBase));
const validRunOutcome=r=>{
 const e=r.outcome_evidence;
 return !e||!e.terminal_skip||(e.hits===0&&e.emitted_events===0&&
  (e.terminal_skip==="no_hits"?r.stages.input==="success"&&r.stages.condition==="skipped":r.stages.check==="failure"));
};
const selectedHistoryBase={runs:{type:"array",maxItems:33,items:selectedRun},attribution:{const:"unverified"},completeness:{const:"unverified"}};
const selectedHistory={oneOf:[
 object({...selectedHistoryBase,state:{const:"not_observed"},runs:{type:"array",maxItems:0}}),
 object({...selectedHistoryBase,state:{const:"observed"},scope:{enum:["selected","shared"]},omitted:object({older:counter,unrecognized:counter})},
  [...Object.keys(selectedHistoryBase),"state","scope"])]};
const selectedLifecycleData=object({selected_tenant_id:id,definition:selectedDefinition,
 queries:{type:"array",maxItems:16,items:{oneOf:[
 object({id,state:{const:"not_observed"}}),object({id,name,scope:{enum:["selected","shared"]},definition_revision:revision,state:{const:"observed"},
 embedded_conditions:object({embedded_sha256:revision,saved_sha256:revision,comparison:{enum:["exact_match","different"]},semantics:{const:"unverified"}})},
 ["id","name","scope","definition_revision","state"])]}},
 history:selectedHistory,desired_active:{type:"boolean"},change_required:{type:"boolean"},wire_contract:{const:"unverified"},
 execution_authority:{const:"unverified"},snapshot:{const:"non_atomic"},completeness:{const:"unverified"}});
const historyData=object({id,kind,start_ts:time,end_ts:time,stages:stageSchema});
const historyObservation={oneOf:[object({state:{const:"observed"},run:historyData}),object({state:{const:"not_observed"}})]};
const lifecycleArgs=object({id,definition_revision:revision,query_revision:revision,expected_active:{type:"boolean"}});
const lifecycleData=object({definition:definitionData,query:object({id,definition_revision:revision}),
 manual:historyObservation,scheduled:historyObservation,snapshot:{const:"non_atomic"},attribution:{const:"unverified"},completeness:{const:"unverified"}});
export const athReadRegistry=createNativeRegistry([
 spec("internal.ath.selected_lifecycle","Inspect selected ATH lifecycle change and revision-pinned declared query dependencies",selectedLifecycleArgs,selectedLifecycleData),
 spec("internal.ath.lifecycle","Verify pinned ATH configuration and observe manual and scheduled execution history",lifecycleArgs,lifecycleData),
 spec("internal.query.dependencies","Inspect observed ATH dependencies of a revision-pinned saved query",object({id,query_revision:revision}),impactData),
 spec("internal.query.saved.test","Test a revision-pinned saved query over a bounded historical window",object({...windowArgs,profile_revision:revision},Object.keys(windowArgs)),object({...previewData,profile_revision:revision},Object.keys(previewData))),
 spec("internal.ath.query.preview","Preview a revision-pinned actionless ATH and saved query",object({...windowArgs,definition_revision:revision,profile_revision:revision},[...Object.keys(windowArgs),"definition_revision"]),object({...previewData,definition_revision:revision,query_id:id,minimum_hits:time,threshold_met:{type:"boolean"},profile_revision:revision},[...Object.keys(previewData),"definition_revision","query_id","minimum_hits","threshold_met"])),
 spec("internal.query.selected_definition","Inspect exact selected or shared condition evidence without execution promotion",
  object({selected_tenant_id:id,id}),selectedQueryDefinition),
 spec("internal.ath.selected_references","Inspect explicit ATH query declarations without running queries or reading history",
  object({selected_tenant_id:id,id:watcherHandle}),selectedReferences),
 spec("internal.query.selected_review","Review selected query definition, declared ATH dependencies and preview eligibility",
  object({selected_tenant_id:id,id,profile_revision:revision},["selected_tenant_id","id"]),selectedQueryReview),
 spec("internal.query.selected_inventory","Read selected root tenant inventory, separating shared definitions",
  object({selected_tenant_id:id}),object({selected_tenant_id:id,items:{type:"array",maxItems:1000,
    items:object({id,name,scope:{enum:["selected","shared"]}})},completeness:{const:"unverified"},execution_authority:{const:"unverified"}})),
 spec("internal.query.selected_detail","Read a selected or shared query summary witnessed in the selected inventory",
  object({selected_tenant_id:id,id}),object({selected_tenant_id:id,items:{type:"array",minItems:1,maxItems:1,
    items:object({id,name,scope:{enum:["selected","shared"]}})},completeness:{const:"unverified"},execution_authority:{const:"unverified"}})),
 spec("internal.ath.selected_inventory","Project explicit selected or shared ATH assignments",object({selected_tenant_id:id}),selectedWatcherData(false)),
 spec("internal.ath.selected_detail","Resolve a witnessed watcher storage handle to exact logical detail",object({selected_tenant_id:id,id:watcherHandle}),selectedWatcherData(true)),
 spec("query.saved.list","List scoped saved query summaries",object({}),inventory(false)),
 spec("query.saved.detail","Read scoped saved query summary",object({id}),summary(false)),
 spec("alert.watcher.list","List scoped ATH summaries",object({}),inventory(true)),
 spec("alert.watcher.detail","Read scoped ATH summary",object({id}),summary(true)),
 spec("ath.run.history","Read one observed manual or scheduled run",object({id,kind}),
  historyData),
 spec("query.saved.definition","Inspect saved native condition tree without execution promotion",object({id}),
  object({id,name,conditions:tree,definition_revision:revision,semantics:{const:"unverified"}})),
 spec("ath.definition.read","Inspect exact actionless single-query threshold definition",object({id}),
  definitionData)
],[]);
const text=value=>typeof value==="string"&&Buffer.byteLength(value)<=256&&
 !/[\u0000-\u001f\u007f-\u009f]/u.test(value);
const row=value=>text(value.name);
const list=(_args,data)=>data.items.every(row)&&new Set(data.items.map(v=>v.id)).size===data.items.length;
const detail=(args,data)=>data.id===args.id&&row(data);
const rule=checkResult=>Object.freeze({checkInput:()=>true,checkResult});
const validWindow=args=>args.end>args.start&&args.end-args.start<=3600000&&args.end<=Date.now();
const validSelection=a=>!["all","all-tenants","all_tenants","root"].includes(a.selected_tenant_id.toLowerCase());
const conditionEvidence=data=>data.conditions.conditions.reduce((n,b)=>n+b.conditions.length,0)<=1024&&
  data.conditions.conditions.every(b=>b.conditions.every(l=>text(l.field)&&text(l.type)&&text(l.op)&&l.value.every(v=>typeof v!=="string"||text(v))));
const actionEvidence=v=>!v||(v.layout==="shared_webhook_actions"?
 v.webhook_action_count+v.universal_webhook_action_count>0&&v.webhook_action_count+v.universal_webhook_action_count<=v.action_count:
 v.email_action_count<=v.action_count&&v.action_condition_count<=v.action_count&&
 v.total_hits_gte.length<=v.action_condition_count&&v.total_hits_gte.every((n,i)=>i===0||v.total_hits_gte[i-1]<=n));
const watcherEvidence=w=>row(w)&&w.name.trim().length>0&&w.logical_id===w.logical_id.trim()&&
 (w.definition_kind!=="single_query_threshold_actionless"||w.query_ids.length===1)&&actionEvidence(w.configuration_evidence)&&
 (w.configuration_evidence?.layout!=="shared_webhook_actions"||w.scope==="shared")&&
 (w.configuration_evidence?.layout!=="custom_alert_action_local"||(w.scope==="selected"&&w.organization_evidence==="matched"&&
  w.query_ids.length===1&&w.configuration_evidence.action_count===1&&w.configuration_evidence.condition_count===1&&
  w.configuration_evidence.action_condition_count===1&&w.configuration_evidence.email_action_count===0&&
  w.configuration_evidence.calculation_count===0&&w.configuration_evidence.total_hits_gte.length===1&&
  text(w.configuration_evidence.custom_alert.condition_name)&&text(w.configuration_evidence.custom_alert.timezone)));
const selectedQueryEvidence=(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&detail(a,d)&&
  conditionEvidence(d.conditions.modifier==="and"?{conditions:{conditions:[d.conditions]}}:d)&&
  (d.execution_shape!=="bare_conditions"||d.conditions.modifier==="or"&&d.conditions.conditions.every(b=>b.conditions.every(l=>!Object.hasOwn(l,"caseSensitive"))));
const pinnedResult=(a,d)=>d.id===a.id&&d.window_start===a.start&&d.window_end===a.end&&d.query_revision===a.query_revision&&d.profile_revision===a.profile_revision&&d.match_observed===(d.reported_total>0);
export const athReadHandlers=Object.freeze({
 "internal.query.selected_definition":Object.freeze({checkInput:validSelection,checkResult:selectedQueryEvidence}),
 "internal.ath.selected_references":Object.freeze({checkInput:validSelection,checkResult:(a,d)=>
   d.selected_tenant_id===a.selected_tenant_id&&d.definition.id===a.id&&watcherEvidence(d.definition)}),
 "internal.query.selected_review":Object.freeze({checkInput:validSelection,checkResult:(a,d)=>{
   const rows=[...d.references,...d.other_observed,...d.unresolved];
   const q=d.query,p=d.preview;
   return d.selected_tenant_id===a.selected_tenant_id&&selectedQueryEvidence(a,q)&&
    rows.length===d.inventory_count&&new Set(rows.map(w=>w.id)).size===rows.length&&
    new Set(rows.map(w=>w.logical_id)).size===rows.length&&rows.every(w=>row(w)&&w.logical_id===w.logical_id.trim())&&
    d.references.every(w=>watcherEvidence(w)&&w.query_ids.includes(a.id))&&
    d.other_observed.every(w=>watcherEvidence(w)&&!w.query_ids.includes(a.id))&&
    p.profile_revision===a.profile_revision&&
    (q.scope==="shared"?p.reason==="shared_definition":q.execution_shape==="extended_definition"?p.reason==="extended_definition":
      p.reason==="profile_unqualified"||p.reason==="selected_wire_unverified"&&!!a.profile_revision);
 }}),
 "internal.ath.selected_lifecycle":Object.freeze({
   checkInput:a=>!["all","all-tenants","all_tenants","root"].includes(a.selected_tenant_id.toLowerCase()),
   checkResult:(a,d)=>{
     const w=d.definition;
     return d.selected_tenant_id===a.selected_tenant_id&&w.id===a.id&&row(w)&&w.name.trim().length>0&&
      w.logical_id===w.logical_id.trim()&&(!a.expected_revision||w.definition_revision===a.expected_revision)&&
      d.desired_active===a.desired_active&&d.change_required===(w.active!==a.desired_active)&&
      watcherEvidence(w)&&
      d.queries.length===w.query_ids.length&&d.queries.every((q,i)=>q.id===w.query_ids[i]&&(q.state==="not_observed"||row(q))&&
        (!q.embedded_conditions||(w.query_ids.length===1&&w.definition_kind==="unrecognized"&&
          (q.embedded_conditions.embedded_sha256===q.embedded_conditions.saved_sha256)===(q.embedded_conditions.comparison==="exact_match"))))&&
      (d.history.state!=="observed"||d.history.scope===w.scope)&&
      new Set(d.history.runs.map(r=>r.run_id_sha256)).size===d.history.runs.length&&
      d.history.runs.filter(r=>r.kind==="manual").length<=1&&d.history.runs.filter(r=>r.kind==="scheduled").length<=32&&
      d.history.runs.every(r=>r.end_ts>=r.start_ts&&validRunOutcome(r));
   }
 }),
 "internal.ath.lifecycle":rule((a,d)=>{
   const w=d.definition,q=d.query;
   return detail(a,w)&&w.active===a.expected_active&&w.definition_revision===a.definition_revision&&
    q.id===w.query_id&&q.definition_revision===a.query_revision&&["manual","scheduled"].every(kind=>{
      const history=d[kind];return history.state==="not_observed"||(history.run.id===a.id&&history.run.kind===kind&&history.run.end_ts>=history.run.start_ts);
    });
 }),
 "internal.query.dependencies":rule((a,d)=>{
   const rows=[...d.references,...d.other_observed,...d.unresolved];
   return d.id===a.id&&d.query_revision===a.query_revision&&rows.length===d.inventory_count&&
    new Set(rows.map(v=>v.id)).size===rows.length&&rows.every(row)&&
    d.references.every(v=>v.query_id===a.id)&&d.other_observed.every(v=>v.query_id!==a.id);
 }),
 "internal.query.saved.test":Object.freeze({checkInput:validWindow,checkResult:pinnedResult}),
 "internal.ath.query.preview":Object.freeze({checkInput:validWindow,checkResult:(a,d)=>pinnedResult(a,d)&&d.definition_revision===a.definition_revision&&d.threshold_met===(d.reported_total>=d.minimum_hits)}),
 "internal.query.selected_inventory":Object.freeze({
   checkInput:a=>!["all","all-tenants","all_tenants","root"].includes(a.selected_tenant_id.toLowerCase()),
   checkResult:(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&list(a,d)
 }),
 "internal.query.selected_detail":Object.freeze({
   checkInput:a=>!["all","all-tenants","all_tenants","root"].includes(a.selected_tenant_id.toLowerCase()),
   checkResult:(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&list(a,d)&&d.items.length===1&&d.items[0].id===a.id
 }),
 "internal.ath.selected_inventory":Object.freeze({
   checkInput:a=>!["all","all-tenants","all_tenants","root"].includes(a.selected_tenant_id.toLowerCase()),
   checkResult:(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&list(a,d)&&
      d.items.every(r=>r.logical_id===r.logical_id.trim())&&new Set(d.items.map(r=>r.logical_id)).size===d.items.length
 }),
 "internal.ath.selected_detail":Object.freeze({
   checkInput:a=>!["all","all-tenants","all_tenants","root"].includes(a.selected_tenant_id.toLowerCase()),
   checkResult:(a,d)=>d.selected_tenant_id===a.selected_tenant_id&&list(a,d)&&d.items.length===1&&d.items[0].id===a.id&&
      d.items[0].logical_id===d.items[0].logical_id.trim()
 }),
 "query.saved.list":rule(list),
 "query.saved.detail":rule(detail),
 "alert.watcher.list":rule(list),
 "alert.watcher.detail":rule(detail),
 "ath.run.history":rule((args,data)=>data.id===args.id&&data.kind===args.kind&&data.end_ts>=data.start_ts),
 "query.saved.definition":rule((args,data)=>detail(args,data)&&conditionEvidence(data)),
 "ath.definition.read":rule(detail)
});
