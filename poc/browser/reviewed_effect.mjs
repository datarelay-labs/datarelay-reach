// Private, build-reviewed exact UI effects. No model-supplied HTTP requests.
import {createHash,randomUUID} from "node:crypto";
import {createConfirmationStore} from "../mcp/confirmation_store.mjs";
import {buildDigest} from "./read_catalog.mjs";
const hash=b=>createHash("sha256").update(b).digest("hex");
const fields=["id","document","path","method","body_sha256","content_type","impact","summary","control"];
const impacts=["RESET","BULK_DELETE","UPGRADE","RESTORE","AUTH_CHANGE","BROAD_DETECTION_CHANGE","COLLECTION_STOP","EXTERNAL_RESPONSE"];
const label=v=>typeof v==="string"&&v.length>0&&v.length<=256&&!/[\x00-\x1f\x7f]/u.test(v);
export function validEffectContract(v){
 return v&&Object.getPrototypeOf(v)===Object.prototype&&Object.keys(v).length===fields.length&&fields.every(k=>Object.hasOwn(v,k))&&
 typeof v.id==="string"&&/^[a-z][a-z0-9_-]{0,47}$/u.test(v.id)&&
 typeof v.document==="string"&&typeof v.path==="string"&&["POST","PUT","PATCH","DELETE"].includes(v.method)&&
 typeof v.body_sha256==="string"&&/^[a-f0-9]{64}$/u.test(v.body_sha256)&&v.content_type==="application/json"&&
 impacts.includes(v.impact)&&label(v.summary)&&label(v.control);
}
export function createReviewedEffect({origin,contractFor,clock=()=>Date.now()}){
 const confirmations=createConfirmationStore({clock,capacity:1});
 let entry=null,closed=false;
 const clear=()=>{if(entry){clearTimeout(entry.timer);confirmations.cancelConnection(entry.connection);entry=null;}};
 const active=e=>!closed&&entry===e&&e.expires>clock()&&contractFor(e.document,e.effect_id)===e.contract;
 const get=()=>{if(entry&&!active(entry))clear();return entry;};
 const view=()=>{const e=get();return e?{...e.contract,id:e.id,state:e.state,expires_at:e.expires}:null;};
 function request(target){
  if(closed||get())return null;
  const contract=contractFor(target.document,target.effect_id);
  if(!validEffectContract(contract)||target.control!==contract.control||typeof target.account!=="string"||!/^[a-f0-9]{64}$/u.test(target.account))return null;
  const connection=randomUUID();
  const binding={connection_id:connection,account_id:target.account,dp_id:hash(origin),operation_id:"browser.effect."+contract.id,
   build_sha256:buildDigest,impact:contract.impact,parameters:{document:contract.document,path:contract.path,method:contract.method,
    body_sha256:contract.body_sha256,content_type:contract.content_type,summary:contract.summary,control:contract.control,
    revision:target.revision,ref:target.ref}};
  const confirmation=confirmations.request(binding);
  const e=entry={...target,contract,connection,binding,id:confirmation.confirmation_id,expires:confirmation.expires_at,state:"PENDING"};
  e.timer=setTimeout(()=>{if(entry===e)clear();},120000);e.timer.unref?.();
  return view();
 }
 function decide(id,decision){
  const e=get();
  if(!e||e.id!==id||e.state!=="PENDING"||!confirmations.decideFromTrustedUi(id,e.binding,decision))return false;
  if(decision==="DENY")clear();else e.state="APPROVED";
  return true;
 }
 function begin(target){
  const e=get();
  if(!e||e.state!=="APPROVED"||["document","effect_id","control","revision","ref","account"].some(k=>target[k]!==e[k])||
   !confirmations.consume(e.id,e.binding))return null;
  e.state="EXECUTING";
  return {active:()=>active(e),response:()=>e.response??null,close:()=>{if(entry===e)clear();}};
 }
 function allow(r){
  const e=get();
  if(!e||e.state!=="EXECUTING"||e.started||r.nativeEffect!==undefined||r.url.href!==origin+e.contract.path||
   r.method!==e.contract.method||r.fetchSite!=="same-origin"||r.fetchDest!=="empty"||
   r.contentType!==e.contract.content_type||!Buffer.isBuffer(r.body)||hash(r.body)!==e.contract.body_sha256)return false;
  e.started=true;return true;
 }
 function observe(r,response){
  const e=get();
  if(e?.state==="EXECUTING"&&e.started&&e.response===undefined&&r.nativeEffect===undefined&&
   r.url.href===origin+e.contract.path&&r.method===e.contract.method&&Buffer.isBuffer(r.body)&&hash(r.body)===e.contract.body_sha256)
   e.response=response.status;
 }
 return Object.freeze({request,view,decide,begin,allow,observe,clear,close(){closed=true;clear();confirmations.close();}});
}
