// Reusable read-only Gateway core candidate, exercised by the native SDK PoC.
// One instance is bound by its trusted caller to one approved browser context.
// No login inputs, arbitrary endpoints, session export, or persistence.
import {randomUUID} from "node:crypto";
const entries=Object.freeze({
 "auth.status":Object.freeze({operation_id:"auth.status",summary:"Native authentication state",area:"authentication",effect:"read",native_auth_required:false,verification:"poc-only"}),
 "user.current":Object.freeze({operation_id:"user.current",summary:"Check current native user read",area:"authentication",effect:"read",native_auth_required:true,verification:"poc-only"})
});
const exact=(v,keys)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&
 Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const ok=data=>({status:"OK",...data});
const fail=status=>({status});
export function createReadGateway(proof){
 if(typeof proof?.status!=="function"||typeof proof?.compareVisibleIdentifier!=="function")throw Error("Trusted native adapter required");
 let adapter=proof,state="UNAUTHENTICATED",busy=false,closed=false,epoch=0;
 const audit=[];
 function record(tool,operation,status){
   audit.push(Object.freeze({request_id:randomUUID(),tool,operation,status}));
   if(audit.length>64)audit.shift();
 }
 function close(){
   closed=true;epoch++;state="CLOSED";adapter=null;
 }
 async function invoke(tool,args={}){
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
       try{
         if(state==="EXPIRED")result=fail("AUTH_REQUIRED");
         else{
           const v=await bound.status();
           if(closed||generation!==epoch)result=fail("AUTH_REQUIRED");
           else if(typeof v?.authenticated!=="boolean")result=fail("UPSTREAM_ERROR");
           else if(!v.authenticated){
             if(state==="ACTIVE"||v.binding_invalid===true)state="EXPIRED";
             result=tool==="auth_status"||op==="auth.status"?ok({authenticated:false}):fail("AUTH_REQUIRED");
           }else{
             state="ACTIVE";
             if(tool==="auth_status"||op==="auth.status")result=ok({authenticated:true});
             else{
               const read=await bound.compareVisibleIdentifier(null);
               if(closed||generation!==epoch)result=fail("AUTH_REQUIRED");
               else if(read?.authenticated===false){state="EXPIRED";result=fail("AUTH_REQUIRED");}
               else if(read?.authenticated===true&&read.current_user_read===true)result=ok({current_user_read:true});
               else result=fail("UPSTREAM_ERROR");
             }
           }
         }
       }finally{busy=false;}
     }
   }catch{result=fail("UPSTREAM_ERROR");}
   record(knownTool,op,result.status);
   return result;
 }
 return Object.freeze({invoke,close,state:()=>state,audit:()=>audit.map(e=>({...e}))});
}
