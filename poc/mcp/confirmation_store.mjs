// PoC reusable confirmation boundary (SEC-05/06/09, T07).
// Trusted caller only. No HTTP/MCP exposure, actual product writes or RBAC.
// Store only fixed metadata and a digest of the normalized operation contract.
import {createHash,randomUUID} from "node:crypto";
const id=v=>typeof v==="string"&&/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(v);
const exact=(v,keys)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&Object.getPrototypeOf(v)===Object.prototype&&
 Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
// Only plain JSON with bounded structure. Reject surprising types and keys;
// normalization and secret exclusion are the verified operation schema's job.
function canonical(v,depth=0,budget={nodes:0}){
 if(++budget.nodes>2048||depth>12)throw Error("Input too complex");
 if(v===null||typeof v==="boolean")return v;
 if(typeof v==="string"&&v.length<=4096)return v;
 if(typeof v==="number"&&Number.isFinite(v)&&(!Number.isInteger(v)||Number.isSafeInteger(v)))return v;
 if(Array.isArray(v)){
   if(v.length>256)throw Error("Input too large");
   return v.map(x=>canonical(x,depth+1,budget));
 }
 if(v&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype){
   const out=Object.create(null),ks=Object.keys(v).sort();
   if(ks.length>128)throw Error("Input too large");
   for(const k of ks){
     if(!/^[A-Za-z0-9_.-]{1,128}$/.test(k)||["__proto__","prototype","constructor"].includes(k))throw Error("Invalid input key");
     out[k]=canonical(v[k],depth+1,budget);
   }
   return out;
 }
 throw Error("Invalid normalized input");
}
function binding(v){
 if(!exact(v,["connection_id","account_id","dp_id","operation_id","build_sha256","parameters","impact"])||
   ![v.connection_id,v.account_id,v.dp_id,v.operation_id].every(id)||
   typeof v.build_sha256!=="string"||!/^[a-f0-9]{64}$/.test(v.build_sha256)||
   !["RESET","BULK_DELETE","UPGRADE","RESTORE","AUTH_CHANGE","BROAD_DETECTION_CHANGE","COLLECTION_STOP","EXTERNAL_RESPONSE","FILE_IMPORT"].includes(v.impact))
   throw Error("Invalid trusted operation binding");
 const json=JSON.stringify(canonical(v.parameters));
 if(Buffer.byteLength(json)>32768)throw Error("Input too large");
 const scope={connection_id:v.connection_id,account_id:v.account_id,dp_id:v.dp_id,operation_id:v.operation_id,
   build_sha256:v.build_sha256,impact:v.impact};
 return {scope,digest:createHash("sha256").update(JSON.stringify([scope,json])).digest("hex")};
}
export function createConfirmationStore({clock=()=>Date.now(),ttlMs=120000,capacity=32}={}){
 if(typeof clock!=="function"||!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>300000||
   !Number.isSafeInteger(capacity)||capacity<1||capacity>128)throw Error("Invalid confirmation limits");
 const pending=new Map();
 let closed=false;
 const expire=()=>{for(const [k,v] of pending)if(v.expires_at<=clock())pending.delete(k);};
 const same=(a,b)=>a.digest===b.digest;
 const publicView=(key,v)=>Object.freeze({confirmation_id:key,...v.scope,expires_at:v.expires_at,state:v.state});
 function request(target){
   if(closed)throw Error("Confirmation store closed");
   const b=binding(target);expire();
   if(pending.size>=capacity)throw Error("Confirmation capacity reached");
   const key=randomUUID(),v={...b,expires_at:clock()+ttlMs,state:"PENDING"};
   pending.set(key,v);return publicView(key,v);
 }
 // Caller must already authenticate the human confirmation UI. This method
 // is never a model tool and cannot authenticate a supplied user identifier.
 function decideFromTrustedUi(key,target,decision){
   expire();
   if(closed||!["APPROVE","DENY"].includes(decision))return false;
   const v=pending.get(key);if(!v||v.state!=="PENDING")return false;
   let b;try{b=binding(target);}catch{return false;}
   if(!same(v,b))return false;
   if(decision==="DENY"){pending.delete(key);return true;}
   v.state="APPROVED";return true;
 }
 // Consume atomically and only immediately before dispatch after native auth
 // and effect revalidation. Never auto-retry an uncertain write.
 function consume(key,target){
   expire();const v=pending.get(key);
   if(closed||!v||v.state!=="APPROVED")return false;
   let b;try{b=binding(target);}catch{return false;}
   if(!same(v,b))return false;
   pending.delete(key);return true;
 }
 return Object.freeze({request,decideFromTrustedUi,consume,
   cancelConnection:connection=>{for(const [k,v] of pending)if(v.scope.connection_id===connection)pending.delete(k);},
   close:()=>{closed=true;pending.clear();}});
}
