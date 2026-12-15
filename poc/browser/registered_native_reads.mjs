// Optional read-only native carrier in the existing registered browser.
import {browserRead,createReadProof} from "./read_catalog.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {createPublicNativeDispatcher} from "../mcp/public_native_operations.mjs";

const allowed=new Set(["query.saved.test","ath.query.preview"]);
const fail=status=>({status});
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
    const result=await page.evaluate(fn,args);
    if(!live()||!["VERIFYING","AI"].includes(phase()))throw Error("Native page unavailable");
    return result;
   }
  };
  try{
   // No write options or raw transport are provided.
   const raw=makeProof(fixedPage,origin);
   const pin=fingerprint(await raw.identityBinding(account,null));
   if(!pin||!live()||phase()!=="VERIFYING")return false;
   const bound=bindIdentity({...raw,identityBinding:async(expected,prior)=>{
    if(expected!==account||(prior!==null&&prior!==pin)||!live()||phase()!=="AI")
     return {authenticated:false};
    const v=await raw.identityBinding(account,pin);
    return prior===null&&v?.authenticated===true&&v.identity_match===true&&v.current_user_read===true?
     {...v,binding:pin}:v;
   }},account);
   current={page,live,dispatch:makeDispatcher(bound)};
   return true;
  }catch{return false;}
 }
 async function execute(page,input){
  if(!input||Object.getPrototypeOf(input)!==Object.prototype||Reflect.ownKeys(input).length!==2||
     !Object.hasOwn(input,"operation")||!Object.hasOwn(input,"parameters"))return fail("INVALID_INPUT");
  if(!allowed.has(input.operation))return fail("UNVERIFIED_OPERATION");
  const active=current;
  if(!active||active.page!==page||!active.live()||phase()!=="AI")return fail("AUTH_REQUIRED");
  if(busy)return fail("BROWSER_BUSY");
  busy=true;
  try{
   const result=await active.dispatch(input.operation,input.parameters);
   if(current!==active||!active.live()||phase()!=="AI")return fail("AUTH_REQUIRED");
   return result;
  }catch{return fail("UPSTREAM_ERROR");}
  finally{busy=false;}
 }
 return Object.freeze({attach,execute,clear});
}
