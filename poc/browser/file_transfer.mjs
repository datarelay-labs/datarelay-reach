import {stat} from "node:fs/promises";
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
 // A download has a page and URL but no CDP request ID. Once two requests overlap,
 // event order does not say which file was announced first: each may have the length of any of them, and no other.
 // Page -> URL -> what was asked for there. A request is kept until its answer is told, and then ten seconds for its download.
 let asked=new WeakMap();
 const tell=(item,bytes)=>Object.assign(item,{told:true,bytes,expires:Date.now()+10000});
 return {
   begin(url,page){
     const open=asked.get(page)??new Map();
     asked.set(page,open);
     const id=key(url),now=Date.now();
     for(const [at,items] of open){
       const left=items.filter(item=>item.expires>now);
       if(left.length)open.set(at,left);else open.delete(at);
     }
     const items=open.get(id)??[];
     // Too much at once to tell apart: for as long as that goes on, nothing of this address is compared.
     if(items.length>=32){open.set(id,[tell({many:true})]);return;}
     if(!items.length&&open.size>=128)open.delete(open.keys().next().value);
     const item={told:false,expires:Infinity};
     open.set(id,[...items,item]);
     return item;
   },
   // The request ended. One that was handed over is a download, whose length nobody knows if its answer was not seen.
   finished(url,page,item,handed=false){
     if(handed){if(item&&!item.told)tell(item);return;}
     const open=asked.get(page),id=key(url),left=open?.get(id)?.filter(other=>other!==item);
     if(left?.length)open.set(id,left);else open?.delete(id);
   },
   note(url,type,attachment=false,headers={},request){
     const length=headers["content-length"];
     const bytes=!headers["content-encoding"]&&/^\d+$/u.test(length)?Number(length):undefined;
     const id=key(url),now=Date.now(),previous=responses.get(id);
     if(request&&attachment)tell(request,bytes);
     if(!mimeValue(type))type=undefined;
     if(type===undefined&&bytes===undefined)return;
     if(responses.size>=128)responses.delete(responses.keys().next().value);
     const current=previous?.expires>now?previous:null;
     if(current?.attachment&&!attachment)return;
     responses.set(id,{type:current&&current.attachment===attachment&&current.type!==type?null:type,
       attachment,expires:now+10000});
   },
   take(url,details=false,page=null){
     if(!url.startsWith("https:"))return undefined;
     const id=key(url),item=responses.get(id),now=Date.now();
     responses.delete(id);
     const open=asked.get(page),from=open?.get(id)?.filter(one=>one.expires>now)??[];
     if(from.length===1&&from[0].told&&!from[0].many)open.delete(id);
     const type=item?.expires>now?item.type:undefined;
     return details?{type,from}:type;
   },
   clear(){responses.clear();asked=new WeakMap();}
 };
}

// Whether a file of this size is one of those that were announced. An answer that has not come cannot be its source, and what
// was announced without a length cannot be compared. The one that fits is over: a later file is not measured by it.
export const announced=(from,size)=>{
 const told=from.filter(item=>item.told),fits=told.find(item=>item.bytes===size);
 if(fits)fits.expires=0;
 return !!fits||!told.length||told.some(({bytes})=>bytes===undefined);
};

// A site may prepare a file for minutes after the click that asked for it, and send it slowly.
const receiveLimitMs=600_000;

// Where Playwright writes a download that is still coming. It is not part of its public face, so it may be missing; then one
// download that is too large cannot be told from the others.
const writtenTo=download=>{try{return download._artifact?._initializer?.absolutePath??null;}catch{return null;}};
// So many looks at the temporary folder in a row may fail before downloads nobody can measure are ended.
const blindLimit=20;

// `onDownload` hears of every download by its number: `started`, then `ready` with the artifact, or `failed` with the reason.
// The call that caused it may have been answered long before; the Core takes a finished file over from this, not from a call.
export function createBrowserFileTransfer(artifacts,responses,spool,canReceive,onDownload=()=>{}){
 let serial=0, generation=0,poll,arrivals=[],expectations=[],blind=0;
 const pending=new Map(),completed=new Map();
 // The browser announces a download on its own session, so it can arrive after the navigation that started it has
 // already failed. A caller that knows a download began waits here for the announcement instead of settling on nothing.
 const active=new Set();
 // A mark identifies a call even when the event counter has not advanced.
 function mark(page=null){
   const call={page,sequence:serial,seen:false,unknown:false};
   if(page)active.add(call);
   return call;
 }
 function announce(expected){
   for(const waiter of [...arrivals]){
     if(expected===null?serial<=(waiter.mark.sequence??waiter.mark):expected!==waiter.mark&&!waiter.mark.unknown)continue;
     clearTimeout(waiter.timer);
     waiter.resolve(true);
     arrivals.splice(arrivals.indexOf(waiter),1);
   }
 }
 function expect(mark,page=null){
   if(mark.unknown||mark.seen||expectations.some(item=>item.mark===mark))return;
   active.delete(mark);
   expectations.push({mark,page});
 }
 function expectedBy(page){
   const matches=item=>!item.page||!page||item.page===page;
   const waiting=expectations.filter(matches);
   const candidates=[...waiting.map(item=>item.mark),...[...active].filter(matches)];
   if(!candidates.length)return null;
   // Announcements carry a page but no action ID. Consume one outstanding announcement
   // without assigning its file when several calls could have caused it.
   if(waiting.length)expectations.splice(expectations.indexOf(waiting[0]),1);
   if(candidates.length>1||candidates[0].unknown){
     for(const call of candidates)call.unknown=true;
     return false;
   }
   candidates[0].seen=true;
   return candidates[0];
 }
 function arrival(mark,ms){
   if(mark.seen||mark.unknown||(!mark.page&&serial>(mark.sequence??mark)))return Promise.resolve(true);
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
       const seen=await spool.checkTemporary(artifacts.fileUsage);
       const coming=[...pending.values()].filter(state=>state.downloading&&!state.status);
       const end=(state,status)=>{state.status??=status;void state.download.cancel().catch(()=>{});};
       blind=seen?.unreadable?blind+1:0;
       if(blind>=blindLimit)for(const state of coming)end(state,"FILE_QUOTA");
       else if(seen?.too_large.length){
         const owners=new Map([...pending.values()].map(state=>[writtenTo(state.download),state]));
         // One that cannot be told apart ends with the others: the limit of one file holds in any case. The file of one that was
         // ended already lies there until the browser has removed it, and says nothing about the others.
         const nameless=seen.too_large.some(path=>!owners.has(path));
         const known=seen.too_large.map(path=>owners.get(path)).filter(state=>coming.includes(state));
         for(const state of nameless&&!known.length?coming:known)end(state,"FILE_TOO_LARGE");
       }
       // The room is shared, so the last one to come gives way, and the next look says whether that was enough.
       else if(seen?.over&&coming.length)end(coming.at(-1),"FILE_QUOTA");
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
     let page=null;
     try{page=download.page?.()??null;}catch{}
     const expected=expectedBy(page);
     if(!canReceive()){
       void download.cancel().catch(()=>{}).then(()=>download.delete()).catch(()=>{});
       announce(expected);
       return;
     }
     const state={download,downloading:true,status:null,work:null,page,expected};
     const work=receive(state).then(result=>{
       if(epoch===generation){
         completed.set(sequence,{result,page,expected});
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
     announce(expected);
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
     const response=responses?.take(download.url(),true,state.page);
     const path=await Promise.race([download.path(),timeout]);
     state.downloading=false;
     if(state.status||!path)return {status:state.status??"DOWNLOAD_CANCELED"};
     const failure=await download.failure?.();
     if(failure)return {status:failure==="canceled"?"DOWNLOAD_CANCELED":"DOWNLOAD_FAILED"};
     if(response?.from.length&&!announced(response.from,(await stat(path)).size))return {status:"DOWNLOAD_FAILED"};
     return await artifacts.ingest(path,download.suggestedFilename(),response?.type);
   }catch{
     const failure=await download.failure?.().catch(()=>null);
     return {status:state.status??(failure==="canceled"?"DOWNLOAD_CANCELED":"DOWNLOAD_FAILED")};
   }finally{
     clearTimeout(timer);
     await download.cancel().catch(()=>{});
     await download.delete().catch(()=>{});
   }
 }
 // What the call that began at `mark` downloaded. `others` are the pages that were there already and are not its own: what one
 // of them downloads meanwhile is not the doing of this call. Nor is what an earlier call was still waiting for.
 async function settle(mark,ms,others=new Set()){
   const mine=(sequence,{page,expected})=>(expected===null?!mark.page&&sequence>(mark.sequence??mark):expected===mark)&&!(page&&others.has(page));
   const active=[...pending].filter(([sequence,state])=>mine(sequence,state));
   if(active.length&&ms>0){
     let timer;
     try{await Promise.race([Promise.all(active.map(([,item])=>item.work)),
       new Promise(resolve=>{timer=setTimeout(resolve,ms);})]);}
     finally{clearTimeout(timer);}
   }
   const results=[...completed].filter(([sequence,item])=>mine(sequence,item)).map(([,{result}])=>result);
   // A download that outlasted the wait is neither delivered nor failed: its artifact appears in the store when it
   // finishes. It is counted, so that the caller never concludes that nothing was downloaded. A download whose result is
   // already recorded is not also counted as running, and an announcement that came after it was expected is not unseen.
   const running=[...pending].filter(([sequence,state])=>mine(sequence,state)&&!completed.has(sequence)).length;
   if(mark.unknown)return {downloads:[],failures:["OUTCOME_UNVERIFIED"],pending:0};
   const unseen=expectations.filter(expected=>expected.mark===mark).length;
   return {downloads:results.filter(result=>result.status==="OK").map(result=>result.data),
     failures:results.filter(result=>result.status!=="OK").map(result=>result.status),pending:running+unseen};
 }
 function clear(){
   generation++;
   active.clear();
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
 return {listen,settle,arrival,expect,mark,finish:call=>active.delete(call),clear,attach};
}
