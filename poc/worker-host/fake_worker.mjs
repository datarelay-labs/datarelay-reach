import {Kind,MAX_PAYLOAD,RequestTracker} from "../worker-protocol/codec.mjs";
import {capability,channel,clock,credit,now} from "./channel.mjs";
import {workerStdio} from "./stdio.mjs";
import {parkedDecisions} from "./parked_decisions.mjs";

const mode=process.argv[2];
const pending=new Map();
let tracker,decisions;
function receive({kind,id,generation,deadline,payload},release){
 if(kind===Kind.HELLO){
   tracker=new RequestTracker(generation);
   wire.establish(payload);
   decisions=parkedDecisions({generation,emit:data=>wire.send(Kind.EVENT,{event:"decision_required",data})});
   wire.send(Kind.HELLO_ACK,{accepted:mode!=="refuse",version:mode==="version"?2:1,
     workerKind:"browser",capabilities:[capability],maxPayload:MAX_PAYLOAD,
     credit:mode==="credit"?{frames:"1",bytes:"16384"}:credit,clock:mode==="clock"?"wall-ms":clock});
   return;
 }
 if(kind===Kind.GOODBYE){wire.send(Kind.GOODBYE);wire.end();return;}
 if(kind===Kind.CANCEL){
   if(tracker.cancel(generation,id)==="CANCELLED")pending.get(id)?.("CANCELLED");
   return;
 }
 if(kind!==Kind.REQUEST)return;
 const admission=tracker.request(generation,id,deadline,now());
 if(admission!=="DISPATCH"){
   wire.send(Kind.RESPONSE,{status:admission,result:{dispatched:false}},id);
   release();
   return;
 }
 const respond=(status,result)=>{
   if(!pending.delete(id))return;
   clearTimeout(timer);
   wire.send(Kind.RESPONSE,{status,...(result?{result}:{})},id);
   if(mode!=="credit")release();
 };
 pending.set(id,respond);
 const timer=setTimeout(()=>{
   const status=tracker.complete(generation,id,now());
   if(status!=="LATE")respond("DEADLINE_EXCEEDED");
 },Math.max(1,Number(deadline-now())));
 function complete(result){
   const status=tracker.complete(generation,id,now());
   if(status==="COMPLETE")respond("OK",result);
   else if(status!=="LATE")respond(status);
 }
 switch(payload.operation){
   case "open":
     complete({status:"OK",browserSettings:{locale:"en-US",timezone_id:"UTC"},pageIds:["fixture-page"]});
     if(mode==="credit")setTimeout(()=>wire.send(Kind.CREDIT,{frames:"16",bytes:"65536"}),200);
     break;
   case "block":
     wire.send(Kind.EVENT,{event:"diagnostic",data:{}});
     break;
   case "slow":
     setTimeout(()=>complete({value:"late"}),80);
     wire.send(Kind.EVENT,{event:"diagnostic",data:{}});
     break;
   case "decide":
     void decisions.park("destination",{hostname:"fixture.test",port:443},{deadline}).then(value=>complete({value}));
     break;
   case "decision":
     decisions.decide(generation,payload.args);
     complete({});
     break;
   case "navigate":
     if(payload.args.input.crash||payload.args.input.url?.endsWith("/hang")){
       wire.send(Kind.EVENT,{event:"diagnostic",data:{partial:"must never be returned"}});
       break;
     }
     complete({body:{status:"OK",data:{value:"fixture"}},pageIds:["fixture-page"]});
     break;
   case "environment":
     complete({keys:Object.keys(process.env).sort()});
     break;
   default: complete({value:payload.args.value});
 }
}
const {input,output}=workerStdio();
const wire=channel(input,output,{receive,loss:()=>{
 if(output.writableFinished)process.exit(0);
 else output.once("finish",()=>process.exit(0));
}});
