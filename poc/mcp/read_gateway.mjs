// Reusable read-only Gateway core candidate, exercised by the native SDK PoC.
// One instance is bound by its trusted caller to one approved browser context.
// No login inputs, arbitrary endpoints, session export, or persistence.
import {randomUUID} from "node:crypto";
import {executableCatalog} from "./catalog_registry.mjs";
const entries=Object.freeze(Object.fromEntries(executableCatalog.map(e=>[e.operation_id,e])));
const exact=(v,keys)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&
 Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const ok=data=>({status:"OK",...data});
const fail=status=>({status});
export function createReadGateway(proof,{timeoutMs=30000,onInvalidated=()=>{},onAudit=()=>{},initiallyAuthenticated=false}={}){
 if(typeof onAudit!=="function"||typeof initiallyAuthenticated!=="boolean"||typeof onInvalidated!=="function"||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>120000)throw Error("Invalid trusted deadline");
 if(typeof proof?.status!=="function"||typeof proof?.compareVisibleIdentifier!=="function")throw Error("Trusted native adapter required");
 let adapter=proof,state=initiallyAuthenticated?"ACTIVE":"UNAUTHENTICATED",busy=false,closed=false,epoch=0;
 const audit=[];
 function record(tool,operation,status,started){
   const event=Object.freeze({request_id:randomUUID(),timestamp:new Date().toISOString(),tool,operation,status,
     elapsed_ms:Math.max(0,Date.now()-started)});
   audit.push(event);try{onAudit(event);}catch{}
   if(audit.length>64)audit.shift();
 }
 let invalidated=false;
 function invalidate(reason){
   if(!invalidated){invalidated=true;try{onInvalidated(reason);}catch{}}
 }
 function close(){
   closed=true;epoch++;state="CLOSED";adapter=null;
 }
 async function invoke(tool,args={}){
   const started=Date.now();
   const knownTool=["auth_status","search_operations","describe_operation","execute_operation"].includes(tool)?tool:"unknown";
   const op=typeof args?.operation_id==="string"&&Object.hasOwn(entries,args.operation_id)?args.operation_id:null;
   let result;
   try{
     if(knownTool==="unknown")result=fail("UNVERIFIED_OPERATION");
     else if(["auth_status","search_operations"].includes(tool)&&!exact(args,[]))result=fail("INVALID_INPUT");
     else if(tool==="describe_operation"&&!exact(args,["operation_id"]))result=fail("INVALID_INPUT");
     else if(tool==="execute_operation"&&(!exact(args,["operation_id","parameters"])||!exact(args.parameters,[])))result=fail("INVALID_INPUT");
     else if(["describe_operation","execute_operation"].includes(tool)&&!op)result=fail("UNVERIFIED_OPERATION");
     else if(closed)result=fail("AUTH_REQUIRED");
     else if(tool==="search_operations")result=ok({operations:Object.values(entries).map(e=>({...e}))});
     else if(tool==="describe_operation")result=ok({operation:{...entries[op]},parameters:{type:"object",properties:{},additionalProperties:false}});
     else if(busy)result=fail("LIMIT_EXCEEDED");
     else{
       busy=true;const generation=epoch;const bound=adapter;
       let timer;
       async function nativeCall(){
         if(state==="EXPIRED")return fail("AUTH_REQUIRED");
         const v=await bound.status();
         if(closed||generation!==epoch)return fail("AUTH_REQUIRED");
         if(typeof v?.authenticated!=="boolean")return fail("UPSTREAM_ERROR");
         if(!v.authenticated){
           if(state==="ACTIVE"||v.binding_invalid===true){state="EXPIRED";invalidate("EXPIRED");}
           return tool==="auth_status"||op==="auth.status"?ok({authenticated:false}):fail("AUTH_REQUIRED");
         }
         state="ACTIVE";
         if(tool==="auth_status"||op==="auth.status")return ok({authenticated:true});
         const read=await bound.compareVisibleIdentifier(null);
         if(closed||generation!==epoch)return fail("AUTH_REQUIRED");
         if(read?.authenticated===false){state="EXPIRED";invalidate("EXPIRED");return fail("AUTH_REQUIRED");}
         if(read?.authenticated===true&&read.current_user_read===true)return ok({current_user_read:true});
         return fail("UPSTREAM_ERROR");
       }
       try{
         // A hung adapter must never hold the connection indefinitely. On a
         // deadline, permanently close the binding. A late adapter result
         // is discarded and cannot initiate another native operation.
         result=await Promise.race([nativeCall(),new Promise(resolve=>{
           timer=setTimeout(()=>{close();invalidate("UPSTREAM_TIMEOUT");resolve(fail("UPSTREAM_TIMEOUT"));},timeoutMs);
         })]);
       }finally{clearTimeout(timer);busy=false;}
     }
   }catch{result=fail("UPSTREAM_ERROR");}
   record(knownTool,op,result.status,started);
   return result;
 }
 return Object.freeze({invoke,close,state:()=>state,audit:()=>audit.map(e=>({...e})),
   recordLifecycle:(tool,status,started)=>{
     if(!["authenticate","logout"].includes(tool)||!["OK","INVALID_INPUT","AUTH_REQUIRED","UPSTREAM_ERROR","UPSTREAM_TIMEOUT","LIMIT_EXCEEDED","OUTCOME_UNKNOWN"].includes(status))return;
     record(tool,null,status,started);
   }});
}
