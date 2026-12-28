import {createHash} from "node:crypto";
import {fileLimits,mimeValue} from "./file_spool.mjs";

let activeUploads=0;

// The synchronous 30-site burst had successful end-to-end uploads up to 12 s.
// Keep the old idle budget and allow up to 15 s for attachment under contention.
export function uploadAttachmentBudget(concurrent,reservationMs=Infinity){
 return Math.max(1,Math.min(15000,5000+500*(concurrent-1),Math.ceil(reservationMs)));
}

// Keep short-lived, binding-local response metadata for Chromium's download events.
export function createDownloadResponses(){
 const responses=new Map();
 const key=url=>createHash("sha256").update(url.split("#",1)[0]).digest("hex");
 return {
   note(url,type,attachment=false){
     if(!mimeValue(type))return;
     if(responses.size>=128)responses.delete(responses.keys().next().value);
     const id=key(url),now=Date.now(),previous=responses.get(id);
     const current=previous?.expires>now?previous:null;
     if(current?.attachment&&!attachment)return;
     responses.set(id,{type:current&&current.attachment===attachment&&current.type!==type?null:type,
       attachment,expires:now+10000});
   },
   take(url){
     if(!url.startsWith("https:"))return undefined;
     const id=key(url),item=responses.get(id);
     responses.delete(id);
     if(item?.expires>Date.now())return item.type;
   },
   clear:()=>responses.clear()
 };
}

// A site may prepare a file for minutes after the click that asked for it, and send it slowly.
const receiveLimitMs=600_000;

// `onDownload` hears of every download by its number: `started`, then `ready` with the artifact, or `failed` with the reason.
// The call that caused it may have been answered long before; the Core takes a finished file over from this, not from a call.
export function createBrowserFileTransfer(artifacts,responses,spool,canReceive,onDownload=()=>{}){
 let serial=0, generation=0,poll,arrivals=[],expectations=[];
 const pending=new Map(),completed=new Map();
 // The browser announces a download on its own session, so it can arrive after the navigation that started it has
 // already failed. A caller that knows a download began waits here for the announcement instead of settling on nothing.
 function announce(){
   for(const waiter of arrivals.filter(item=>serial>item.mark)){
     clearTimeout(waiter.timer);
     waiter.resolve(true);
   }
   arrivals=arrivals.filter(item=>serial<=item.mark);
 }
 // The browser said a download is starting, but its announcement did not arrive within the wait. The download exists even
 // though it cannot be seen yet, and the call that started it must say so.
 function expect(mark){
   if(!expectations.includes(mark)&&expectations.length<64)expectations.push(mark);
 }
 function arrival(mark,ms){
   if(serial>mark)return Promise.resolve(true);
   return new Promise(resolve=>{
     const waiter={mark,resolve,timer:setTimeout(()=>{
       arrivals=arrivals.filter(item=>item!==waiter);
       resolve(false);
     },Math.max(1,ms))};
     waiter.timer.unref?.();
     arrivals.push(waiter);
   });
 }
 function startMonitor(){
   if(poll||!spool)return;
   poll=setTimeout(async()=>{
     try{
       const status=await spool.checkTemporary(artifacts.fileUsage);
       if(status)for(const state of pending.values()){
         if(!state.downloading)continue;
         state.status??=status;
         void state.download.cancel().catch(()=>{});
       }
     }finally{
       poll=undefined;
       if(pending.size)startMonitor();
       else spool.forgetTemporary();
     }
   },150);
   poll.unref();
 }
 function listen(context){
   context.on("download",download=>{
     const sequence=++serial,epoch=generation;
     if(!canReceive()){
       void download.cancel().catch(()=>{}).then(()=>download.delete()).catch(()=>{});
       announce();
       return;
     }
     const state={download,downloading:true,status:null,work:null};
     const work=receive(state).then(result=>{
       if(epoch===generation){
         completed.set(sequence,result);
         if(completed.size>64)completed.delete(completed.keys().next().value);
       }
       onDownload(epoch===generation&&result.status==="OK"?{sequence,phase:"ready",id:result.data.id}:
         {sequence,phase:"failed",status:result.status==="OK"?"DOWNLOAD_CANCELED":result.status});
     }).finally(()=>{
       pending.delete(sequence);
       // A finished or canceled download no longer occupies temporary space. Do not wait for the next
       // poll: a stale reading would reject an upload that fits right after a canceled download.
       if(spool&&![...pending.values()].some(item=>item.downloading))spool.forgetTemporary();
     });
     state.work=work;
     pending.set(sequence,state);
     onDownload({sequence,phase:"started"});
     startMonitor();
     announce();
   });
 }
 async function receive(state){
   const {download}=state;
   let timer;
   try{
     if(pending.size>=fileLimits.items)return {status:"ARTIFACT_LIMIT"};
     const timeout=new Promise(resolve=>{
       timer=setTimeout(()=>resolve(null),receiveLimitMs);
       timer.unref();
     });
     const path=await Promise.race([download.path(),timeout]);
     state.downloading=false;
     if(state.status||!path)return {status:state.status??"DOWNLOAD_CANCELED"};
     return await artifacts.ingest(path,download.suggestedFilename(),responses?.take(download.url()));
   }catch{
     const failure=await download.failure().catch(()=>null);
     return {status:state.status??(failure==="canceled"?"DOWNLOAD_CANCELED":"DOWNLOAD_FAILED")};
   }finally{
     clearTimeout(timer);
     await download.cancel().catch(()=>{});
     await download.delete().catch(()=>{});
   }
 }
 async function settle(mark,ms){
   const active=[...pending].filter(([sequence])=>sequence>mark);
   if(active.length&&ms>0){
     let timer;
     try{await Promise.race([Promise.all(active.map(([,item])=>item.work)),
       new Promise(resolve=>{timer=setTimeout(resolve,ms);})]);}
     finally{clearTimeout(timer);}
   }
   const results=[...completed].filter(([sequence])=>sequence>mark).map(([,result])=>result);
   // A download that outlasted the wait is neither delivered nor failed: its artifact appears in the store when it
   // finishes. It is counted, so that the caller never concludes that nothing was downloaded. A download whose result is
   // already recorded is not also counted as running, and an announcement that came after it was expected is not unseen.
   const running=[...pending].filter(([sequence])=>sequence>mark&&!completed.has(sequence)).length;
   const unseen=expectations.filter(expected=>expected>=mark&&serial<=expected).length;
   return {downloads:results.filter(result=>result.status==="OK").map(result=>result.data),
     failures:results.filter(result=>result.status!=="OK").map(result=>result.status),pending:running+unseen};
 }
 function clear(){
   generation++;
   expectations=[];
   responses?.clear();
   completed.clear();
   for(const state of pending.values()){
     state.status="DOWNLOAD_CANCELED";
     void state.download.cancel().catch(()=>{});
   }
 }
 async function attach(page,element,ids,stillCurrent,reservationEnd=Infinity,dropTarget=null){
   activeUploads++;
   const started=performance.now();
   let selected, direct, chooser, timer, listener, input=element;
   try{
     const properties=await element.evaluate(node=>({
       direct:node.matches('input[type="file"]'),multiple:node.multiple,directory:node.webkitdirectory
     }));
     direct=properties.direct;
     if(properties.directory)return {status:"UPLOAD_TARGET_UNSUPPORTED"};
     if(direct&&ids.length>1&&!properties.multiple)return {status:"UPLOAD_MULTIPLE_UNSUPPORTED"};
     selected=await artifacts.attachments(ids);
     if(selected.status!=="OK")return selected;
     const payload=selected.files.map(file=>file.payload);
     if(!await stillCurrent())return {status:"STALE_REFERENCE",data:{reason:"upload_target_changed"}};
     const deadline=started+uploadAttachmentBudget(activeUploads,reservationEnd-started);
     const remaining=()=>{
       const ms=Math.ceil(deadline-performance.now());
       if(ms<=0)throw Error("Upload attachment deadline");
       return ms;
     };
     if(dropTarget){
       // Playwright reads path-based drop files into memory, unlike its input attachment path.
       if(typeof payload[0]==="string")return {status:"UPLOAD_TARGET_UNSUPPORTED"};
       await dropTarget.drop({files:payload},{timeout:remaining()});
       return {status:"OK",data:{outcome:"FILES_DROPPED",files:selected.files.map(file=>file.metadata)}};
     }
     if(direct){
       await element.setInputFiles(payload,{timeout:remaining()});
     }else{
       let finishChooser;
       const armed=new Promise(resolve=>{finishChooser=resolve;});
       listener=value=>{chooser=value;finishChooser(value);};
       page.once("filechooser",listener);
       await element.click({timeout:remaining(),noWaitAfter:true});
       if(!chooser){
         timer=setTimeout(()=>finishChooser(null),Math.min(2000,remaining()));
         await armed;
       }
       if(!chooser)return {status:"UPLOAD_TARGET_UNSUPPORTED"};
       input=chooser.element();
       if(!await stillCurrent())return {status:"STALE_REFERENCE",data:{reason:"upload_target_changed"}};
       const directory=await input.evaluate(node=>node.webkitdirectory);
       if(directory)return {status:"UPLOAD_TARGET_UNSUPPORTED"};
       if(ids.length>1&&!chooser.isMultiple())return {status:"UPLOAD_MULTIPLE_UNSUPPORTED"};
       await chooser.setFiles(payload,{timeout:remaining()});
     }
     const files=selected.files.map(file=>file.metadata);
     if(typeof payload[0]==="string"){
       // A change handler may already have cleared or replaced the selection.
       const actual=await input.evaluate(node=>[...node.files].slice(0,16).map(file=>[file.name,file.size,file.type])).catch(()=>[]);
       for(const [index,file] of files.entries()){
         const [name,size,mime]=actual[index]??[];
         if(name===(file.attached_name??file.name)&&size===file.bytes&&mimeValue(mime))file.attached_mime_type=mime;
       }
     }
     return {status:"OK",data:{outcome:"FILES_ATTACHED",files}};
   }catch{return {status:"UPLOAD_FAILED"};}
   finally{
     activeUploads--;
     clearTimeout(timer);
     if(listener)page.off("filechooser",listener);
     selected?.release?.();
   }
 }
 return {listen,settle,arrival,expect,mark:()=>serial,clear,attach};
}
