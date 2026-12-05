import {createHash} from "node:crypto";
import {fileLimits,mimeValue} from "./file_spool.mjs";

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

export function createBrowserFileTransfer(artifacts,responses,spool,canReceive){
 let serial=0, generation=0,poll;
 const pending=new Map(),completed=new Map();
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
       return;
     }
     const state={download,downloading:true,status:null,work:null};
     const work=receive(state).then(result=>{
       if(epoch===generation){
         completed.set(sequence,result);
         if(completed.size>64)completed.delete(completed.keys().next().value);
       }
     }).finally(()=>{
       pending.delete(sequence);
       // A finished or canceled download no longer occupies temporary space. Do not wait for the next
       // poll: a stale reading would reject an upload that fits right after a canceled download.
       if(spool&&![...pending.values()].some(item=>item.downloading))spool.forgetTemporary();
     });
     state.work=work;
     pending.set(sequence,state);
     startMonitor();
   });
 }
 async function receive(state){
   const {download}=state;
   let timer;
   try{
     if(pending.size>=fileLimits.items)return {status:"ARTIFACT_LIMIT"};
     const timeout=new Promise(resolve=>{
       timer=setTimeout(()=>resolve(null),60000);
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
   return {downloads:results.filter(result=>result.status==="OK").map(result=>result.data),
     failures:results.filter(result=>result.status!=="OK").map(result=>result.status)};
 }
 function clear(){
   generation++;
   responses?.clear();
   completed.clear();
   for(const state of pending.values()){
     state.status="DOWNLOAD_CANCELED";
     void state.download.cancel().catch(()=>{});
   }
 }
 async function attach(page,element,ids,stillCurrent,timeout){
   const direct=await element.evaluate(node=>node.matches('input[type="file"]'));
   const selected=await artifacts.attachments(ids);
   if(selected.status!=="OK")return selected;
   const payload=selected.files.map(file=>file.payload);
   let chooser, timer, listener, input=element;
   const deadline=Date.now()+timeout;
   try{
     if(!await stillCurrent())return {status:"STALE_REFERENCE"};
     if(direct){
       if(ids.length>1&&!await element.evaluate(node=>node.multiple))return {status:"UPLOAD_MULTIPLE_UNSUPPORTED"};
       await element.setInputFiles(payload,{timeout:Math.max(1,deadline-Date.now())});
     }else{
       const armed=new Promise(resolve=>{
         listener=resolve;
         page.once("filechooser",listener);
         timer=setTimeout(()=>resolve(null),Math.min(2000,timeout));
       });
       [chooser]=await Promise.all([armed,element.click({timeout,noWaitAfter:true})]);
       if(!chooser)return {status:"UPLOAD_TARGET_UNSUPPORTED"};
       if(ids.length>1&&!chooser.isMultiple())return {status:"UPLOAD_MULTIPLE_UNSUPPORTED"};
       await chooser.setFiles(payload,{timeout:Math.max(1,deadline-Date.now())});
       input=chooser.element();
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
   }catch{return {status:direct||chooser?"UPLOAD_FAILED":"UPLOAD_TARGET_UNSUPPORTED"};}
   finally{
     clearTimeout(timer);
     if(listener)page.off("filechooser",listener);
     selected.release();
   }
 }
 return {listen,settle,mark:()=>serial,clear,attach};
}
