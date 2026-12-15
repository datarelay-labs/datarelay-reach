// Optional native carrier in the existing registered browser. Public reads remain read-only.
import {randomUUID} from "node:crypto";
import {isDeepStrictEqual} from "node:util";
import {browserRead,buildDigest,createReadProof} from "./read_catalog.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {createPublicNativeDispatcher,nativeOperationRegistry} from "../mcp/public_native_operations.mjs";
import Ajv from "ajv";
import {composeReadEngines} from "../native-api/read_engines.mjs";
import {athReadRegistry} from "../native-api/ath_reads.mjs";
import {inactiveAthBody,savedQueryCreateBody} from "./planned_body_permit.mjs";

const {createAthReadEngine,createQueryReadEngine}=composeReadEngines(Ajv);

const allowed=new Set(["query.saved.test","ath.query.preview"]);
const planOperation="internal.ath.schedule.plan",recoveryOperation="internal.ath.schedule.reconcile";
const creationOperations=Object.freeze({"internal.ath.create.plan":"ath.definition.create","internal.query.create.plan":"query.saved.create"});
function creationInput(id,value){
 const ath=id==="ath.definition.create";
 const keys=ath?["name","query_id","interval_minutes","minimum_hits"]:["name","event_type"];
 if(!plain(value)||Reflect.ownKeys(value).length!==keys.length||!keys.every(k=>Object.hasOwn(value,k))||
    typeof value.name!=="string"||!value.name.trim()||value.name!==value.name.trim()||
    Buffer.byteLength(value.name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(value.name))return null;
 if(ath){
  if(!identifier(value.query_id)||![value.interval_minutes,value.minimum_hits].every(n=>Number.isSafeInteger(n)&&n>0))return null;
 }else if(!/^[A-Za-z0-9_. -]+$/u.test(value.name)||typeof value.event_type!=="string"||
    !value.event_type.trim()||Buffer.byteLength(value.event_type)>256||/[\x00-\x1f\x7f-\x9f]/u.test(value.event_type))return null;
 return Object.freeze({...value});
}
const hex=value=>typeof value==="string"&&/^[a-f0-9]{64}$/u.test(value);
const identifier=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,128}$/u.test(value);
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;
// Private, upstream-verified scope; never accepted from an MCP caller.
const nativeScope=value=>hex(value?.build_revision)&&identifier(value?.tenant_id)&&
 typeof value?.organization_id==="string"&&value.organization_id.length>0&&value.organization_id.length<=256&&
 !/[\x00-\x1f\x7f-\x9f]/u.test(value.organization_id);
const failure=new Set(["AUTH_REQUIRED","FORBIDDEN","CONFLICT","NOT_OBSERVED","REVISION_CHANGED","INVALID_INPUT","UPSTREAM_ERROR"]);
function scheduleInput(value,recovery){
 const keys=["id","name","query_id","interval_minutes","minimum_hits","expected_minutes",...(recovery?["query_revision"]:[])];
 if(!plain(value)||Reflect.ownKeys(value).length!==keys.length||!keys.every(key=>Object.hasOwn(value,key))||
    !identifier(value.id)||!identifier(value.query_id)||typeof value.name!=="string"||!value.name.trim()||
    value.name!==value.name.trim()||Buffer.byteLength(value.name)>256||/[\x00-\x1f\x7f-\x9f]/u.test(value.name)||
    ![value.interval_minutes,value.minimum_hits,value.expected_minutes].every(n=>Number.isSafeInteger(n)&&n>0)||
    recovery&&!hex(value.query_revision))return null;
 const {query_revision,...parameters}=value;
 return {parameters:Object.freeze(parameters),query_revision};
}
function readFailure(value){return fail(failure.has(value?.status)?value.status:"UPSTREAM_ERROR");}
const fail=status=>({status});
const markerHeader="x-isoc-native-effect";
const scheduleOperation="ath.definition.schedule";

// Only a private, already validated plan may create this one-shot grant.
// Keep normal browser traffic on its original route. The marker is never
// forwarded to DP; the existing browser connection and native RBAC remain.
async function runExactEffect(page,{url,bodyJson,live,signal,run}){
 const marker=randomUUID(),pending=new Set();
 let armed=true,admitted=false,forwarded=false,failed=false,installed=false;
 async function handle(route){
  const request=route.request();
  const method=request.method(),target=request.url()===url;
  let headers;
  try{headers=request.headers();}catch{failed=true;await route.abort().catch(()=>{});return;}
  const marked=Object.hasOwn(headers,markerHeader);
  if(!marked){
   if(armed&&target&&method==="PUT"){await route.abort().catch(()=>{});return;}
   await route.fallback();return;
  }
  // Consume synchronously before any await. Never grant a second attempt.
  let exact=false;
  try{exact=armed&&!admitted&&!signal?.aborted&&live()&&target&&method==="PUT"&&
    headers[markerHeader]===marker&&headers["content-type"]==="application/json"&&
    request.frame()===page.mainFrame()&&request.postDataBuffer()?.equals(Buffer.from(bodyJson));}catch{}
  if(!exact){await route.abort().catch(()=>{});return;}
  admitted=true;
  try{
   const all=await request.allHeaders();
   if(!armed||signal?.aborted||!live()||all[markerHeader]!==marker){
    failed=true;await route.abort().catch(()=>{});return;
   }
   delete all[markerHeader];
   await route.fallback({headers:all});
   forwarded=true;
  }catch{failed=true;await route.abort().catch(()=>{});}
 }
 const handler=route=>{
  const task=handle(route).catch(async()=>{failed=true;await route.abort().catch(()=>{});});
  pending.add(task);void task.finally(()=>pending.delete(task));
  return task;
 };
 let outcome;
 try{
  await page.route("**/*",handler);installed=true;
  if(!live()||signal?.aborted)throw Error("Native effect unavailable");
  outcome=await run(marker);
 }catch{failed=true;}
 finally{
  armed=false;
  if(installed){try{await page.unroute("**/*",handler);}catch{failed=true;}}
  await Promise.allSettled([...pending]);
 }
 if(failed||signal?.aborted||!live())return fail("OUTCOME_UNKNOWN");
 const status=outcome?.status;
 const evaluator_status=["OK","FORBIDDEN","AUTH_REQUIRED","CONFLICT","REVISION_CHANGED","NOT_OBSERVED",
   "UNCHANGED","INVALID_INPUT","OUTCOME_UNKNOWN","UPSTREAM_ERROR"].includes(status)?status:"OUTCOME_UNKNOWN";
 // This describes local evaluator/route quiescence only, not a remote commit
 // or proof that no other browser/application effect occurred.
 return {status:"NATIVE_EFFECT_QUIESCED",data:{admitted:admitted&&forwarded,evaluator_status}};
}

const fingerprint=v=>v?.authenticated===true&&v.identity_match===true&&v.current_user_read===true&&
 typeof v.binding==="string"&&/^[a-f0-9]{64}$/.test(v.binding)?v.binding:null;

// Account is from the Core's registered DP record, never a tool parameter.
// Pin the exact human hand-back page, upstream identity and client epoch.
// A failed optional proof leaves the Universal Browser usable, not native-ready.
export function createRegisteredNativeReads({origin,account,phase,epoch,isPage,
 makeProof=createReadProof,bindIdentity=bindNativeIdentity,makeDispatcher=createPublicNativeDispatcher}){
 let current=null,busy=false,serial=0;
 function clear(){serial++;current=null;}
 function exactPage(page){
  try{return isPage(page)&&!page.isClosed?.()&&new URL(page.url()).origin===origin;}catch{return false;}
 }
 async function attach(page){
  clear();
  const ticket=serial,generation=epoch();
  const live=()=>serial===ticket&&epoch()===generation&&exactPage(page);
  if(phase()!=="VERIFYING"||!live())return false;
  const fixedPage={
   url:()=>page.url(),
   evaluate:async(fn,args)=>{
    if(fn!==browserRead||!live()||!["VERIFYING","AI"].includes(phase()))throw Error("Native page unavailable");
    // The only write-shaped evaluator reachable through this carrier is
    // explicitly read-only plan OR reconciliation. Never send an effect.
    if(args?.op?.id==="ath.definition.schedule"&&
       (args.nativeEffect||Boolean(args.nativePlan)===Boolean(args.nativeAthReconcile)||phase()!=="AI"))
     throw Error("Native write unavailable");
    if(["ath.definition.create","query.saved.create"].includes(args?.op?.id)&&
       (args.nativeCreationInspection!==true||args.nativePlan!==true||args.nativeEffect||phase()!=="AI"))
     throw Error("Native creation unavailable");
    const result=await page.evaluate(fn,args);
    if(!live()||!["VERIFYING","AI"].includes(phase()))throw Error("Native page unavailable");
    return result;
   }
  };
  try{
   // Read-only inspection does not enable a native write method.
   const raw=makeProof(fixedPage,origin,{allowAthInspection:true,allowCreationInspection:true,strictAthInventory:true});
   const pin=fingerprint(await raw.identityBinding(account,null));
   if(!pin||!live()||phase()!=="VERIFYING")return false;
   const bound=bindIdentity({...raw,identityBinding:async(expected,prior)=>{
    if(expected!==account||(prior!==null&&prior!==pin)||!live()||phase()!=="AI")
     return {authenticated:false};
    const v=await raw.identityBinding(account,pin);
    return prior===null&&v?.authenticated===true&&v.identity_match===true&&v.current_user_read===true?
     {...v,binding:pin}:v;
   }},account);
   current={page,live,dispatch:makeDispatcher(bound,{createQueryReadEngine}),athReads:createAthReadEngine(async(id,args)=>{
    if(!["query.saved.definition","ath.definition.read"].includes(id))return bound.inspectInventoryCandidate(id,args);
    if((await bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await raw.inspectAthDefinition(id,account,pin,args);
    if((await bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    return value;
   }),raw,bound,pin,plan:null};
   return true;
  }catch{return false;}
 }
 async function execute(page,input){
  if(!input||Object.getPrototypeOf(input)!==Object.prototype||Reflect.ownKeys(input).length!==2||
     !Object.hasOwn(input,"operation")||!Object.hasOwn(input,"parameters"))return fail("INVALID_INPUT");
  const creation=Object.hasOwn(creationOperations,input.operation)?creationOperations[input.operation]:null;
  const creationParameters=creation?creationInput(creation,input.parameters):null;
  if(creation&&!creationParameters)return fail("INVALID_INPUT");
  const internal=input.operation===planOperation||input.operation===recoveryOperation;
  const athRead=athReadRegistry.operation(input.operation,athReadRegistry.revision)!==undefined;
  if(!creation&&!internal&&!athRead&&!allowed.has(input.operation))return fail("UNVERIFIED_OPERATION");
  const inspection=internal?scheduleInput(input.parameters,input.operation===recoveryOperation):null;
  if(internal&&!inspection)return fail("INVALID_INPUT");
  const active=current;
  if(!active||active.page!==page||!active.live()||phase()!=="AI")return fail("AUTH_REQUIRED");
  if(busy)return fail("BROWSER_BUSY");
  busy=true;
  if(input.operation===planOperation)active.plan=null;
  try{
   let result;
   if(athRead)result=await active.athReads.execute(input.operation,input.parameters,athReadRegistry.revision);
   else if(creation){
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const value=await active.raw.planCreation(creation,account,active.pin,creationParameters);
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(value?.status!=="NATIVE_PLAN")return readFailure(value);
    const data=value.data,ath=creation==="ath.definition.create";
    if(!plain(data)||Reflect.ownKeys(data).length!==(ath?5:4)||!nativeScope(data)||!plain(data.body)||
       data.tenant_id!==data.body.cust_id||
       !(ath?hex(data.query_revision)&&inactiveAthBody(data.body,creationParameters,account):
        savedQueryCreateBody(data.body,creationParameters)))return fail("UPSTREAM_ERROR");
    // No saved effect grant: a creation plan cannot authorize executeEffect.
    result={status:"NATIVE_PLAN",data:{...data,body_json:JSON.stringify(data.body),
      identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
   }
   else if(!internal)result=await active.dispatch(input.operation,input.parameters);
   else{
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    const {parameters,query_revision}=inspection;
    const recovery=input.operation===recoveryOperation;
    const value=recovery?
      await active.raw.inspectAthScheduleOutcome(account,active.pin,parameters,query_revision):
      await active.raw.planAthSchedule(account,active.pin,parameters);
    if((await active.bound.status()).authenticated!==true)return fail("AUTH_REQUIRED");
    if(recovery&&value?.status==="OK"){
     const data=value.data;
     if(!plain(data)||Reflect.ownKeys(data).length!==8||!nativeScope(data)||data.id!==parameters.id||
        data.name!==parameters.name||data.active!==false||data.interval_minutes!==parameters.interval_minutes||
        data.query_revision!==query_revision)return fail("UPSTREAM_ERROR");
     result={status:"OK",data:{...data,identity_binding:active.pin,registry_revision:nativeOperationRegistry.revision}};
    }else if(!recovery&&value?.status==="NATIVE_PLAN"){
     const data=value.data;
     if(!plain(data)||Reflect.ownKeys(data).length!==5||!nativeScope(data)||!plain(data.body)||
        data.tenant_id!==data.body.cust_id||!hex(data.query_revision)||
        !inactiveAthBody(data.body,parameters))return fail("UPSTREAM_ERROR");
     result={status:"NATIVE_PLAN",data:{...data,body_json:JSON.stringify(data.body),identity_binding:active.pin,
       registry_revision:nativeOperationRegistry.revision}};
    }else if(!recovery&&value?.status==="UNCHANGED"){
     const data=value.data;
     result=parameters.interval_minutes===parameters.expected_minutes&&data?.id===parameters.id&&
       data.name===parameters.name&&data.active===false&&data.interval_minutes===parameters.interval_minutes?
       {status:"UNCHANGED",data:{id:data.id,name:data.name,active:false,interval_minutes:data.interval_minutes}}:
       fail("UPSTREAM_ERROR");
    }else result=readFailure(value);
   }
   if(current!==active||!active.live()||phase()!=="AI")return fail("AUTH_REQUIRED");
   if(input.operation===planOperation&&result.status==="NATIVE_PLAN"){
    // The original plan belongs to this page/epoch. A later planning call
    // supersedes it; recovery and public previews never create a grant.
    active.plan={parameters:structuredClone(inspection.parameters),data:structuredClone(result.data)};
   }
   return result;
  }catch{return fail("UPSTREAM_ERROR");}
  finally{busy=false;}
 }
 // Private Core IPC only; never reachable from execute()/native_read.
 async function executeEffect(page,input,signal){
  if(!plain(input)||Reflect.ownKeys(input).length!==3||input.operation!==scheduleOperation||
     !Object.hasOwn(input,"parameters")||!Object.hasOwn(input,"plan"))return fail("INVALID_INPUT");
  const inspection=scheduleInput(input.parameters,false);
  if(!inspection||!plain(input.plan))return fail("INVALID_INPUT");
  const active=current;
  const live=()=>current===active&&active?.page===page&&active.live()&&phase()==="AI";
  if(!live()||signal?.aborted)return fail("AUTH_REQUIRED");
  if(busy)return fail("BROWSER_BUSY");
  const planned=active.plan;
  if(!planned||!isDeepStrictEqual(planned.parameters,inspection.parameters)||
     !isDeepStrictEqual(planned.data,input.plan))return fail("CONFLICT");
  active.plan=null;busy=true;
  try{
   if((await active.bound.status()).authenticated!==true||!live()||signal?.aborted)return fail("AUTH_REQUIRED");
   const data=planned.data,parameters=planned.parameters;
   return await runExactEffect(page,{
    url:origin+"/api/alert_watchers/"+encodeURIComponent(parameters.id),
    bodyJson:data.body_json,live,signal,
    run:marker=>page.evaluate(browserRead,{origin,op:{id:scheduleOperation,path:"/api/alert_watchers",method:"PUT"},
      field:"trusted_binding",expected:account,denial:false,buildDigest,binding:active.pin,parameters,
      nativeEffect:marker,nativeAthQueryRevision:data.query_revision}),
   });
  }catch{return fail("OUTCOME_UNKNOWN");}
  finally{busy=false;}
 }
 return Object.freeze({attach,execute,executeEffect,clear});
}
