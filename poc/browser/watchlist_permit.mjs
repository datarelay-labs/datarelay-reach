// Build the one exact Watchlist write from validated request fields and the native
// preflight's tenant and stored fields. The browser repeats preflight immediately
// before dispatch; a changed wire body has no permit and never leaves the relay.
import {randomUUID} from "node:crypto";

const path="/api/lookups";
const identifier=/^[A-Za-z0-9_-]{1,128}$/u;

export function createWatchlistPermits(gate,generation){
 const tenantOf=plan=>typeof plan?.data?.tenant==="string"&&identifier.test(plan.data.tenant)?plan.data.tenant:null;
 const grantAndRun=async(epoch,method,target,body,run)=>{
  if(generation()!==epoch)return {status:"AUTH_REQUIRED"};
  const nativeEffect=randomUUID();
  const revoke=gate.grant({method,path:target,body:JSON.stringify(body),nativeEffect});
  try{return await run(nativeEffect,false);}
  finally{revoke();}
 };
 return {
  create:async(parameters,run)=>{
   const epoch=generation();
   if(epoch===null)return {status:"AUTH_REQUIRED"};
   const {name,type,values}=parameters;
   const plan=await run(null,true);
   if(plan?.status!=="NATIVE_PLAN")return plan;
   const tenant=tenantOf(plan);
   if(tenant===null)return {status:"UPSTREAM_ERROR"};
   return grantAndRun(epoch,"POST",path,{name,type,values:[...values],cust_id:tenant},run);
  },
  // Add or remove listed values. The relay computes the exact resulting list from the stored one, so the caller
  // never needs (and never receives) the stored values. The replace shape has no permit.
  values:async(parameters,run)=>{
   const epoch=generation();
   if(epoch===null)return {status:"AUTH_REQUIRED"};
   const {id,mode,values}=parameters;
   if(typeof id!=="string"||!identifier.test(id)||!["add","remove"].includes(mode)||!Array.isArray(values))
    return {status:"INVALID_INPUT"};
   const plan=await run(null,true);
   if(plan?.status!=="NATIVE_PLAN")return plan;
   const tenant=tenantOf(plan),{type,values:stored,name}=plan.data;
   if(tenant===null||typeof type!=="string"||!Array.isArray(stored)||typeof name!=="string")return {status:"UPSTREAM_ERROR"};
   const present=new Set(stored),listed=new Set(values);
   const next=mode==="add"?[...stored,...values.filter(value=>!present.has(value))]:stored.filter(value=>!listed.has(value));
   if(!next.length||next.length>2000)return {status:"UPSTREAM_ERROR"};
   return grantAndRun(epoch,"PUT",path+"/"+id,{name,cust_id:tenant,type,values:next},run);
  },
  rename:async(parameters,run)=>{
   const epoch=generation();
   if(epoch===null)return {status:"AUTH_REQUIRED"};
   const {id,name}=parameters;
   if(typeof id!=="string"||!identifier.test(id))return {status:"INVALID_INPUT"};
   const plan=await run(null,true);
   if(plan?.status!=="NATIVE_PLAN")return plan;
   const tenant=tenantOf(plan),{type,values}=plan.data;
   if(tenant===null||typeof type!=="string"||!Array.isArray(values))return {status:"UPSTREAM_ERROR"};
   return grantAndRun(epoch,"PUT",path+"/"+id,{name,cust_id:tenant,type,values:[...values]},run);
  }
 };
}
