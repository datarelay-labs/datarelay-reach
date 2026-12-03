// A bounded, reviewed data-only browser upload. This is not a parser/IDS
// validator. Executable/configuration formats must use a reviewed product
// validator instead of this deliberately narrow token-list contract.
import {createHash,randomUUID} from "node:crypto";
import {createConfirmationStore} from "../mcp/confirmation_store.mjs";
import {buildDigest} from "./read_catalog.mjs";
import {validDownloadSpec,validDownloadBytes} from "./reviewed_download.mjs";
const exact=(v,keys)=>v&&Object.getPrototypeOf(v)===Object.prototype&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const hash=value=>createHash("sha256").update(value).digest("hex");
const maxAge=120000;
export function validUploadContract(v){
 return exact(v,["id","document","path","field","name","mime_type","max_bytes","validation"])&&
  typeof v.id==="string"&&/^[a-z][a-z0-9_-]{0,47}$/u.test(v.id)&&
  typeof v.document==="string"&&typeof v.path==="string"&&typeof v.field==="string"&&/^[A-Za-z][A-Za-z0-9_-]{0,31}$/u.test(v.field)&&
  v.validation==="token-list-v1"&&v.mime_type==="application/json"&&v.max_bytes<=65536&&
  validDownloadSpec({name:v.name,mime_type:v.mime_type,max_bytes:v.max_bytes});
}
function validated(bytes,contract){
 if(!validDownloadBytes(bytes,{name:contract.name,mime_type:contract.mime_type,max_bytes:contract.max_bytes}))return false;
 try{
  const data=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
  return Array.isArray(data)&&data.length>0&&data.length<=1000&&new Set(data).size===data.length&&
   data.every(value=>typeof value==="string"&&/^[A-Za-z0-9_.:-]{1,128}$/u.test(value));
 }catch{return false;}
}
// Match the exact native Chromium multipart form (one file, no hidden fields,
// extra values, duplicate file parts or filename changes). Never infer intent
// from the MIME type alone. No file-system paths or arbitrary multipart.
export function matchesReviewedMultipart(request,contract,bytes){
 if(request.method!=="POST"||request.nativeEffect!==undefined||!Buffer.isBuffer(request.body))return false;
 const match=/^multipart\/form-data; boundary=([A-Za-z0-9_-]{1,70})$/u.exec(request.contentType??"");
 if(!match)return false;
 const boundary=match[1],prefix=Buffer.from("--"+boundary+"\r\nContent-Disposition: form-data; name=\""+contract.field+
  "\"; filename=\""+contract.name+"\"\r\nContent-Type: "+contract.mime_type+"\r\n\r\n");
 const suffix=Buffer.from("\r\n--"+boundary+"--\r\n");
 return !bytes.includes(Buffer.from("\r\n--"+boundary))&&request.body.length===prefix.length+bytes.length+suffix.length&&
  request.body.subarray(0,prefix.length).equals(prefix)&&request.body.subarray(prefix.length,prefix.length+bytes.length).equals(bytes)&&
  request.body.subarray(prefix.length+bytes.length).equals(suffix);
}
export function createReviewedUpload({origin,contractFor,clock=()=>Date.now()}){
 const confirmations=createConfirmationStore({clock,ttlMs:maxAge,capacity:1});
 let current=null,closed=false;
 function clear(){
  if(current){
   confirmations.cancelConnection(current.connection);
   clearTimeout(current.timer);
   current.bytes?.fill(0);
   current=null;
  }
 }
 function active(entry){
  return !closed&&current===entry&&entry.expires>clock()&&contractFor(entry.document,entry.action,entry.field)===entry.contract;
 }
 function get(){
  if(current&&!active(current))clear();
  return current;
 }
 function request({document,action,field,revision,ref,account}){
  if(closed||get())return null;
  const contract=contractFor(document,action,field);
  if(!validUploadContract(contract)||typeof account!=="string"||!/^[a-f0-9]{64}$/u.test(account))return null;
  current={id:randomUUID(),connection:randomUUID(),document,action,field,revision,ref,account,contract,
   expires:clock()+maxAge,state:"AWAITING_FILE"};
  const entry=current;
  entry.timer=setTimeout(()=>{if(current===entry)clear();},maxAge);entry.timer.unref?.();
  return view();
 }
 function view(){
  const entry=get();
  if(!entry)return null;
  const {id,state,expires,contract,manifest}=entry;
  return Object.freeze({id,state,expires_at:expires,document:contract.document,path:contract.path,
   filename:contract.name,max_bytes:contract.max_bytes,validation:contract.validation,
   ...(manifest?{file:manifest}:{})});
 }
 function select(id,name,bytes){
  const entry=get();
  if(!entry||entry.id!==id||entry.state!=="AWAITING_FILE"||name!==entry.contract.name||!validated(bytes,entry.contract))return false;
  const data=Buffer.from(bytes);
  const manifest=Object.freeze({name,bytes:data.length,sha256:hash(data)});
  const target={connection_id:entry.connection,account_id:entry.account,dp_id:hash(origin),
   operation_id:"browser.upload."+entry.contract.id,build_sha256:buildDigest,impact:"FILE_IMPORT",
   parameters:{document:entry.contract.document,path:entry.contract.path,field:entry.field,...manifest}};
  try{
   const confirmation=confirmations.request(target);
   entry.bytes=data;entry.manifest=manifest;entry.target=target;entry.confirmation=confirmation.confirmation_id;
   entry.state="PENDING";return true;
  }catch{data.fill(0);return false;}
 }
 function decide(id,decision){
  const entry=get();
  if(!entry||entry.id!==id||entry.state!=="PENDING"||
     !confirmations.decideFromTrustedUi(entry.confirmation,entry.target,decision))return false;
  if(decision==="DENY")clear();else entry.state="APPROVED";
  return true;
 }
 function begin({document,action,field,revision,ref,account}){
  const entry=get();
  if(!entry||entry.state!=="APPROVED"||[document,action,field,revision,ref,account].some((v,i)=>
    v!==[entry.document,entry.action,entry.field,entry.revision,entry.ref,entry.account][i])||
    !confirmations.consume(entry.confirmation,entry.target))return null;
  entry.state="EXECUTING";
  const bytes=Buffer.from(entry.bytes);
  return Object.freeze({name:entry.contract.name,mimeType:entry.contract.mime_type,bytes,
   active:()=>active(entry)&&entry.state==="EXECUTING",
   started:()=>entry.started===true,response:()=>entry.response??null,
   close(){bytes.fill(0);if(current===entry)clear();}});
 }
 function allow(request){
  const entry=get();
  if(!entry||entry.state!=="EXECUTING"||entry.started||request.url.href!==entry.action||
     request.fetchSite!=="same-origin"||!matchesReviewedMultipart(request,entry.contract,entry.bytes))return false;
  entry.started=true;entry.requestHash=hash(request.body);return true;
 }
 function observe(request,response){
  const entry=get();
  if(!entry||entry.state!=="EXECUTING"||!entry.started||entry.response!==undefined||
     request.url.href!==entry.action||request.method!=="POST"||hash(request.body)!==entry.requestHash)return;
  entry.response=response.status;
 }
 return Object.freeze({request,view,select,decide,begin,allow,observe,clear,close(){closed=true;clear();confirmations.close();}});
}
