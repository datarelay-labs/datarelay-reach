// What a worker lets leave about a refusal: short lowercase words and counters, never page text, addresses or values.
// The Core validates the same vocabulary again before it writes a journal line.
export const DIAGNOSTIC_WORD=/^[a-z_]{1,32}$/u;
const NAMED_ATTRIBUTES=new Set(["class","style","aria","data"]);
export function explained(event){
 if(!event||typeof event!=="object")return null;
 let data;
 if(event.kind==="isolation_denied"){
   data={kind:event.kind,cause:event.cause,stage:event.stage,main:event.main,rounds:event.rounds,attempts:event.attempts,
     frames:event.frames,ms:event.ms};
 }else if(event.kind==="cursor_stale"){
   const kinds=event.mutations?.kinds??{},attributes=event.mutations?.attributes??{};
   const other=Object.entries(attributes).filter(([name])=>!NAMED_ATTRIBUTES.has(name)).reduce((sum,[,value])=>sum+(Number.isSafeInteger(value)?value:0),0);
   data={kind:event.kind,cause:event.cause,child_list:kinds.childList,attributes:kinds.attributes,character_data:kinds.characterData,
     class:attributes.class,style:attributes.style,aria:attributes.aria,data:attributes.data,other};
 }else if(event.kind==="browser_request"&&Number.isSafeInteger(event.status)&&event.status>=400){
   // A request the upstream or the relay refused. Only the keyed route alias of the address is kept, as a number made of its
   // first six hex digits: enough to tell that two sightings are one request (the answer a client reads carries the same
   // alias), and nothing from which an address, a query or a value can be read.
   const alias=typeof event.path==="string"?/^route:([a-f0-9]{6})[a-f0-9]{18}$/u.exec(event.path)?.[1]:undefined;
   data={kind:"request_refused",source:event.source,method:typeof event.method==="string"?event.method.toLowerCase():undefined,
     dest:event.destination,category:event.category,asked_as:typeof event.mode==="string"?event.mode.toLowerCase():undefined,
     status:event.status,route:alias===undefined?undefined:parseInt(alias,16),reply:event.reply,ms:event.ms};
 }else if(event.kind==="slow_call"){
   data={kind:event.kind,operation:event.operation,ms:event.ms,waited:event.waited,read:event.read,response:event.document_response,loaded:event.document_loaded};
 }else if(event.kind==="restore_timed"){
   data={kind:event.kind,ms:event.ms,launched:event.launched,committed:event.committed,identity:event.identity,loaded:event.loaded,
     watched:event.watched,proven:event.proven,handback:event.handback};
 }else if(event.kind==="sign_in_renewed"){
   data={kind:event.kind,status:event.status,left_s:event.left_s};
 }else return null;
 const out={};
 for(const [key,value] of Object.entries(data)){
   if(typeof value==="string"&&DIAGNOSTIC_WORD.test(value))out[key]=value;
   else if(Number.isSafeInteger(value)&&value>=0)out[key]=value;
 }
 return out.kind===undefined?null:out;
}
