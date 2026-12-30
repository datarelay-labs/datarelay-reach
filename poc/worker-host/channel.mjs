import {CreditWindow, ErrorCode, FrameDecoder, Kind, MAX_PAYLOAD, MAX_U64, encodeFrame} from "../worker-protocol/codec.mjs";

export const clock = "monotonic-ms";
export const now = () => process.hrtime.bigint() / 1000000n;
export const capability = "public-browser";
export const credit = {frames:"64",bytes:String(64*(MAX_PAYLOAD+36))};
export const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
export const decimal = value => typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/u.test(value) && BigInt(value)<=MAX_U64;
export function requireProtocol(condition,code="BAD_CONTROL"){
 if(!condition)throw Object.assign(Error(code),{code});
}

const data = kind => kind>=Kind.REQUEST && kind<=Kind.EVENT || kind>Kind.GOODBYE || kind===0;
const identified = kind => [Kind.REQUEST,Kind.RESPONSE,Kind.CANCEL].includes(kind);

export function channel(input,output,{generation,receive,loss}){
 const decoder=new FrameDecoder(), incoming=new CreditWindow(), outgoing=new CreditWindow();
 const queue=[];
 let ended=false, ready=false, endRequested=false, stale=0n, maxPayload=MAX_PAYLOAD;
 incoming.grant(BigInt(credit.frames),BigInt(credit.bytes));
 function write(bytes){
   requireProtocol((output.writableLength??0)<512*1024,"CREDIT_VIOLATION");
   output.write(bytes);
 }
 function send(kind,payload={},id=0n,deadline=0n,onSent){
   if(ended)return null;
   const body=Buffer.from(JSON.stringify(payload));
   requireProtocol(body.length<=(kind===Kind.HELLO||kind===Kind.HELLO_ACK?MAX_PAYLOAD:maxPayload),"PAYLOAD_TOO_LARGE");
   const bytes=encodeFrame({version:1,kind,flags:0,id,generation,deadline},body);
   const item={bytes,onSent};
   if(!data(kind)||!queue.length&&outgoing.take(BigInt(bytes.length))){
     write(bytes);
     onSent?.();
   }else{
     requireProtocol(queue.length<256,"CREDIT_VIOLATION");
     queue.push(item);
   }
   return ()=>{
     const index=queue.indexOf(item);
     if(index<0)return false;
     queue.splice(index,1);
     flush();
     return true;
   };
 }
 function flush(){
   while(queue.length&&outgoing.take(BigInt(queue[0].bytes.length))){
     const {bytes,onSent}=queue.shift();
     write(bytes);
     onSent?.();
   }
   if(endRequested&&!queue.length)output.end();
 }
 function grant({frames,bytes}){
   requireProtocol(decimal(frames)&&decimal(bytes));
   outgoing.grant(BigInt(frames),BigInt(bytes));
   flush();
 }
 function establish(payload){
   requireProtocol(object(payload.credit)&&decimal(payload.credit.frames)&&decimal(payload.credit.bytes)&&
     Number.isInteger(payload.maxPayload)&&payload.maxPayload>=128&&payload.maxPayload<=MAX_PAYLOAD&&
     Array.isArray(payload.capabilities)&&payload.capabilities.every(c=>typeof c==="string")&&
     new Set(payload.capabilities).size===payload.capabilities.length,"BAD_HANDSHAKE");
   maxPayload=payload.maxPayload;
   ready=true;
   grant(payload.credit);
 }
 function stop(error){
   if(ended)return;
   if(error?.code && ErrorCode[error.code]){
     try{send(Kind.ERROR,{code:ErrorCode[error.code]});send(Kind.GOODBYE);}catch{}
   }
   ended=true;
   queue.length=0;
   output.end();
   loss(error);
 }
 function frame(message,size,ignored=false){
   if(ended)return;
   if(generation===undefined){
     requireProtocol(message.kind===Kind.HELLO&&message.generation>0n,"BAD_HANDSHAKE");
     generation=message.generation;
   }
   if(message.generation<generation){
     if(stale<MAX_U64)stale++;
     return;
   }
   requireProtocol(message.generation===generation,"FUTURE_GENERATION");
   const {kind,id,deadline,payload}=message;
   if(!ignored)requireProtocol(identified(kind)?id>0n:kind===Kind.ERROR||id===0n);
   requireProtocol(kind===Kind.REQUEST||deadline===0n);
   if(data(kind)){
     requireProtocol(ready,"BAD_HANDSHAKE");
     requireProtocol(incoming.take(BigInt(size)),"CREDIT_VIOLATION");
   }
   let released=false;
   const release=()=>{
     if(released||ended||!data(kind))return;
     released=true;
     incoming.grant(1n,BigInt(size));
     send(Kind.CREDIT,{frames:"1",bytes:String(size)});
   };
   if(ignored){release();return;}
   if(kind===Kind.CREDIT){requireProtocol(ready,"BAD_HANDSHAKE");grant(payload);return;}
   if(kind===Kind.PING){
     requireProtocol(ready&&decimal(payload.nonce));
     send(Kind.PONG,{nonce:payload.nonce});return;
   }
   if(kind===Kind.CANCEL||kind===Kind.GOODBYE)requireProtocol(Object.keys(payload).length===0||
     kind===Kind.CANCEL&&Object.keys(payload).length===1&&payload.reason==="HUMAN_CONTROL");
   if(kind===Kind.ERROR)requireProtocol(Number.isInteger(payload.code)&&Object.values(ErrorCode).includes(payload.code));
   receive(message,release);
 }
 input.on("data",bytes=>{
   if(!ended)try{decoder.feed(bytes,frame,(header,size)=>frame(header,size,true));}catch(error){stop(error);}
 });
 input.on("end",()=>{if(!ended)try{decoder.finish();stop();}catch(error){stop(error);}});
 input.on("error",()=>stop());
 output.on("error",()=>stop());
 return {send,establish,stop,end:()=>{
   endRequested=true;
   if(!queue.length)output.end();
 },get maxPayload(){return maxPayload;},get stale(){return stale;}};
}
