import {isIP} from "node:net";
import {decimal,now} from "./channel.mjs";

export function decisionValue(kind,value){
 // A registered site's own resources are dialled by one address, so its decision is null or one numeric IP.
 if(kind==="site_destination")return value===null||typeof value==="string"&&isIP(value)!==0;
 if(kind==="registered_origin")return value===null||typeof value==="string"&&value.length>0&&value.length<=128;
 if(kind!=="destination")return false;
 return value===null||typeof value==="string"&&isIP(value)!==0||
   Array.isArray(value)&&value.length>0&&value.length<=16&&value.every(ip=>typeof ip==="string"&&isIP(ip)!==0);
}

export function parkedDecisions({emit,generation,time=now,limit=32}){
 const pending=new Map();
 let sequence=0n, closed=false;
 const deny=kind=>kind==="registered_origin"?false:null;
 function park(kind,target,{signal,deadline=0n}={}){
   const expires=time()+4000n;
   const expiry=deadline&&deadline<expires?deadline:expires;
   if(closed||signal?.aborted||expiry<=time()||pending.size>=limit)return Promise.resolve(deny(kind));
   const correlation=String(++sequence);
   return new Promise(resolve=>{
     let unsend;
     const stop=()=>finish(deny(kind));
     const timer=setTimeout(stop,Number(expiry-time()));
     function finish(value){
       pending.delete(correlation);
       clearTimeout(timer);
       signal?.removeEventListener("abort",stop);
       if(typeof unsend==="function")unsend();
       resolve(value);
     }
     pending.set(correlation,{kind,expiry,finish});
     signal?.addEventListener("abort",stop,{once:true});
     try{unsend=emit({kind,target,correlation,expires:String(expiry)});}
     catch{stop();}
   });
 }
 function decide(frameGeneration,{correlation,value}){
   if(frameGeneration!==generation||!decimal(correlation))return;
   const entry=pending.get(correlation);
   if(!entry)return;
   const {expiry,kind,finish}=entry;
   finish(time()>=expiry||!decisionValue(kind,value)?deny(kind):value);
 }
 function close(){
   closed=true;
   for(const {kind,finish} of pending.values())finish(deny(kind));
 }
 return {park,decide,close};
}
