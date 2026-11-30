// Private acceptance coordinator: three separately authenticated designated
// lab bindings. No login, API registration, model-facing endpoint or writes.
import {summarizeRoles} from "../browser/tenant_role_proof.mjs";
const roles=["admin","mcp-reader","mcp-tenant"];
const validRefs=v=>Array.isArray(v)&&v.length===2&&v[0]!==v[1]&&v.every(x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x));
export async function verifyRoleAcceptance(bindings){
 const reports={},observations=Object.fromEntries(roles.map(r=>[r,"NOT_RUN"]));
 const result=()=>({observations,summary:summarizeRoles(reports)});
 if(!bindings||!roles.every(r=>typeof bindings[r]?.proof?.inspectRoleCandidate==="function")||new Set(roles.map(r=>bindings[r])).size!==3||new Set(roles.map(r=>bindings[r].proof)).size!==3)return result();
 async function observe(role,refs){
   try{
     const r=await bindings[role].proof.inspectRoleCandidate(refs);
     observations[role]=["OK","AUTH_REQUIRED","UPSTREAM_ERROR","UNVERIFIED_OPERATION"].includes(r?.status)?r.status:"UPSTREAM_ERROR";
     if(r?.status==="OK"&&r.report?.authenticated===true){reports[role]=r.report;return r;}
     return null;
   }catch{observations[role]="UPSTREAM_ERROR";return null;}
 }
 const admin=await observe("admin",null);
 // Only references observed in the designated admin's native scope can be
 // used. Never take tenant IDs from a model or serialize them in evidence.
 if(!admin||!summarizeRoles(reports).admin_reference||!validRefs(admin.targets))return result();
 const refs=Object.freeze([...admin.targets]);
 for(const role of roles.slice(1))await observe(role,refs);
 return result();
}
