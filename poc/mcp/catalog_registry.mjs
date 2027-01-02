// Offline discovery and verified PoC catalog are deliberately separate.
// Discovery metadata is never executable or returned by MCP tool discovery.
import {readFileSync} from "node:fs";
import {approvedBuildsFor} from "../browser/build_policy.mjs";
const load=url=>JSON.parse(readFileSync(url,"utf8"));
const known=Object.freeze({
 "auth.status":Object.freeze({path:"/auth/is_authenticated",native_auth_required:false,summary:"Native authentication state"}),
 "user.current":Object.freeze({path:"/auth/getcurrentuser",native_auth_required:true,summary:"Check current native user read"})
});
const areas=Object.freeze(["system","sensor","connector","data","detection","event","case","parser","ids","report"]);
const validId=v=>typeof v==="string"&&/^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)+$/.test(v);
const keys=(v,k)=>v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
export function validateCatalog(raw,discovered){
 if(raw?.status!=="poc-only"||raw.product!=="Stellar Cyber"||raw.version!=="7.0.0"||
    typeof raw.ui_build!=="string"||! /^[a-f0-9]{64}$/.test(raw.build_sha256)||!Array.isArray(raw.operations)||
    raw.operations.length!==Object.keys(known).length)throw Error("Invalid read catalog");
 if(!approvedBuildsFor(null).some(entry=>entry.build_sha256===raw.build_sha256))throw Error("Invalid read catalog build");
 const ids=new Set(),out=[];
 for(const op of raw.operations){
   if(!keys(op,["id","method","path","effect","native_auth_required","evidence"])||
      !Object.hasOwn(known,op.id)||ids.has(op.id)||op.method!=="GET"||op.effect!=="read"||
      op.path!==known[op.id].path||op.native_auth_required!==known[op.id].native_auth_required||
      typeof op.evidence!=="string"||!op.evidence.trim())throw Error("Invalid executable entry");
   ids.add(op.id);
   out.push(Object.freeze({operation_id:op.id,summary:known[op.id].summary,area:"authentication",
     effect:"read",risk_class:"ordinary_read",native_auth_required:op.native_auth_required,verification:"poc-only",product_version:raw.version}));
 }
 if(discovered?.status!=="discovered-only"||discovered.product!==raw.product||discovered.version!==raw.version||
    discovered.build_sha256!==raw.build_sha256||!Array.isArray(discovered.entries)||!Array.isArray(discovered.unresolved))
   throw Error("Invalid discovery catalog");
 const routes=new Set(),covered=new Set();
 for(const e of discovered.entries){
   if(!keys(e,["id","area","method","route","source","verification"])||!validId(e.id)||ids.has(e.id)||
      !areas.includes(e.area)||!["GET","POST"].includes(e.method)||!["generated","legacy"].includes(e.source)||
      e.verification!=="discovered"||typeof e.route!=="string"||e.route.length>128||
      !/^\/[A-Za-z0-9_-]+(?:\/(?:[A-Za-z0-9_-]+|:[A-Za-z_][A-Za-z0-9_]*))*$/.test(e.route)||
      routes.has(e.method+" "+e.route))throw Error("Invalid discovery entry");
   ids.add(e.id);routes.add(e.method+" "+e.route);covered.add(e.area);
 }
 for(const e of discovered.unresolved){
   if(!keys(e,["area","reason"])||!areas.includes(e.area)||covered.has(e.area)||
     typeof e.reason!=="string"||!e.reason.trim())throw Error("Invalid unresolved area");
   covered.add(e.area);
 }
 if(covered.size!==areas.length)throw Error("Discovery coverage incomplete");
 return Object.freeze(out);
}
const raw=load(new URL("../browser/operation_catalog.json",import.meta.url));
const discovered=load(new URL("./discovered_catalog.json",import.meta.url));
export const executableCatalog=validateCatalog(raw,discovered);
export const executableIds=Object.freeze(executableCatalog.map(x=>x.operation_id));

// Bounded discovery over verified PoC operations only. No raw routes, evidence,
// unpublished candidates, or user/tenant impersonation in the public result.
const freezeTree=v=>{if(v&&typeof v==="object"){for(const x of Object.values(v))freezeTree(x);Object.freeze(v);}return v;};
export const searchSchema=freezeTree({type:"object",properties:{
 query:{type:"string",maxLength:128},
 area:{type:"string",enum:["authentication",...areas]},
 page:{type:"integer",minimum:1,maximum:10000},
 page_size:{type:"integer",minimum:1,maximum:50}
},additionalProperties:false});
export function searchOperations(input={},catalog=executableCatalog){
 if(!input||Object.getPrototypeOf(input)!==Object.prototype||Object.keys(input).some(k=>!Object.hasOwn(searchSchema.properties,k)))throw Error("Invalid search input");
 const {query="",area,page=1,page_size=20}=input;
 if(typeof query!=="string"||query.length>128||/[\x00-\x1f\x7f]/u.test(query)||
    (area!==undefined&&!searchSchema.properties.area.enum.includes(area)&&!catalog.some(entry=>entry.area===area))||
    !Number.isSafeInteger(page)||page<1||page>10000||!Number.isSafeInteger(page_size)||page_size<1||page_size>50)
   throw Error("Invalid search input");
 const terms=query.trim().toLowerCase().split(/\s+/).filter(Boolean);
 const found=catalog.filter(e=>(area===undefined||e.area===area)&&
   terms.every(t=>(e.operation_id+" "+e.summary+" "+e.area).toLowerCase().includes(t)));
 const offset=(page-1)*page_size;
 return {operations:found.slice(offset,offset+page_size).map(e=>({...e})),
   pagination:{page,page_size,total:found.length,has_more:offset+page_size<found.length}};
}
export function describeOperation(id){
 const op=executableCatalog.find(e=>e.operation_id===id);
 if(!op)return null;
 const fields=id==="auth.status"?{authenticated:{type:"boolean"}}:{current_user_read:{type:"boolean",const:true}};
 return {operation:{...op},parameters:{type:"object",properties:{},additionalProperties:false},
   result_schema:{type:"object",properties:{status:{const:"OK"},...fields},required:["status",...Object.keys(fields)],additionalProperties:false}};
}
