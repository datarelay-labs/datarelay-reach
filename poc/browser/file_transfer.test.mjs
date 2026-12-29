import test from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {createBrowserFileTransfer,uploadAttachmentBudget} from "./file_transfer.mjs";

test("upload attachment budget keeps the idle limit and scales to the measured burst within a batch",()=>{
 assert.equal(uploadAttachmentBudget(1),5000);
 assert.equal(uploadAttachmentBudget(10),9500);
 assert.equal(uploadAttachmentBudget(20),14500);
 assert.equal(uploadAttachmentBudget(30),15000);
 assert.equal(uploadAttachmentBudget(100),15000);
 assert.equal(uploadAttachmentBudget(30,711.1),712);
 assert.equal(uploadAttachmentBudget(1,-1),1);
});

test("native attachment errors survive cleanup and chooser attachments recheck the reference",async()=>{
 const page=new EventEmitter(),ids=["file"];
 let releases=0, attachmentTimeout;
 const transfer=createBrowserFileTransfer({attachments:async()=>({
   status:"OK",files:[{payload:{buffer:Buffer.from("file")},metadata:{}}],release:()=>{releases++;}
 })});
 const direct={
   evaluate:async()=>({direct:true,multiple:false,directory:false}),
   setInputFiles:async(_payload,{timeout})=>{attachmentTimeout=timeout;throw Error("stuck");}
 };
 assert.equal((await transfer.attach(page,direct,ids,async()=>true)).status,"UPLOAD_FAILED");
 assert.ok(attachmentTimeout>1000&&attachmentTimeout<=5000);
 const button={
   evaluate:async()=>({direct:false}),
   click:async()=>page.emit("filechooser",{element:()=>direct,setFiles:()=>assert.fail("stale chooser")})
 };
 let checks=0;
 assert.equal((await transfer.attach(page,button,ids,async()=>++checks===1)).status,"STALE_REFERENCE");
 assert.equal(page.listenerCount("filechooser"),0);
 assert.equal(releases,2);
});

function announcedDownload(outcome){
 return {path:async()=>"/spool/file",suggestedFilename:()=>"file.bin",url:()=>"https://fixture.invalid/file",
   cancel:async()=>{},delete:async()=>{},failure:async()=>null,outcome};
}

test("a caller that knows a download began waits for its announcement and settles its result",async()=>{
 const context=new EventEmitter();
 const transfer=createBrowserFileTransfer({ingest:async()=>({status:"FILE_QUOTA"})},undefined,undefined,()=>true);
 transfer.listen(context);
 const mark=transfer.mark();
 const arrived=transfer.arrival(mark,2000);
 let announced=false;
 setTimeout(()=>{announced=true;context.emit("download",announcedDownload());},50);
 assert.equal(await arrived,true);
 assert.equal(announced,true,"the wait ended on the announcement, not before it");
 const settled=await transfer.settle(mark,2000);
 assert.deepEqual(settled,{downloads:[],failures:["FILE_QUOTA"],pending:0});
});

test("waiting for a download announcement is bounded and ignores downloads announced before the mark",async()=>{
 const context=new EventEmitter();
 const transfer=createBrowserFileTransfer({ingest:async()=>({status:"OK",data:{}})},undefined,undefined,()=>true);
 transfer.listen(context);
 context.emit("download",announcedDownload());
 const mark=transfer.mark();
 const started=performance.now();
 assert.equal(await transfer.arrival(mark,60),false);
 assert.ok(performance.now()-started<1000);
 assert.equal(await transfer.arrival(mark.sequence-1,60),true,"an earlier announcement already counts for an earlier mark");
});

test("a download that outlasts the wait is reported as pending, then delivered when it finishes",async()=>{
 const context=new EventEmitter();
 let finish;
 const gate=new Promise(resolve=>{finish=resolve;});
 const transfer=createBrowserFileTransfer({ingest:async()=>{await gate;return {status:"OK",data:{id:"artifact"}};}},undefined,undefined,()=>true);
 transfer.listen(context);
 const mark=transfer.mark();
 context.emit("download",announcedDownload());
 assert.deepEqual(await transfer.settle(mark,20),{downloads:[],failures:[],pending:1},"unfinished, so neither delivered nor silently absent");
 finish();
 assert.deepEqual(await transfer.settle(mark,2000),{downloads:[{id:"artifact"}],failures:[],pending:0});
 assert.deepEqual(await transfer.settle(mark,0),{downloads:[{id:"artifact"}],failures:[],pending:0},"a finished download is never counted twice");
});

test("a download the browser announced but whose announcement has not arrived is pending until it does",async()=>{
 const context=new EventEmitter();
 const transfer=createBrowserFileTransfer({ingest:async()=>({status:"OK",data:{id:"late"}})},undefined,undefined,()=>true);
 transfer.listen(context);
 const mark=transfer.mark();
 assert.equal(await transfer.arrival(mark,20),false);
 transfer.expect(mark);
 assert.deepEqual(await transfer.settle(mark,0),{downloads:[],failures:[],pending:1});
 context.emit("download",announcedDownload());
 assert.deepEqual(await transfer.settle(mark,2000),{downloads:[{id:"late"}],failures:[],pending:0},"the arrived download replaces the expectation");
 transfer.expect(transfer.mark());
 transfer.clear();
 assert.deepEqual(await transfer.settle(0,0),{downloads:[],failures:[],pending:0},"a cleared session expects nothing");
});

test("every download is told of when it starts and when it is there, whoever still waits for it",async()=>{
 const context=new EventEmitter(),told=[];
 const outcomes=[{status:"OK",data:{id:"worker-file"}},{status:"FILE_TOO_LARGE"}];
 let finish;
 const slow=new Promise(resolve=>{finish=resolve;});
 const transfer=createBrowserFileTransfer({ingest:async()=>{await slow;return outcomes.shift();}},undefined,undefined,()=>true,
   event=>told.push(event));
 transfer.listen(context);
 const mark=transfer.mark();
 context.emit("download",announcedDownload());
 // The call that asked for the file is answered long before the site has made it.
 assert.deepEqual(await transfer.settle(mark,10),{downloads:[],failures:[],pending:1});
 assert.deepEqual(told,[{sequence:1,phase:"started"}]);
 finish();
 await transfer.settle(mark,1000);
 assert.deepEqual(told[1],{sequence:1,phase:"ready",id:"worker-file"});
 context.emit("download",announcedDownload());
 await transfer.settle(1,1000);
 assert.deepEqual(told.slice(2),[{sequence:2,phase:"started"},{sequence:2,phase:"failed",status:"FILE_TOO_LARGE"}]);
});

test("a download of a session that was cleared is told of as canceled, never as a file",async()=>{
 const context=new EventEmitter(),told=[];
 let finish;
 const slow=new Promise(resolve=>{finish=resolve;});
 const transfer=createBrowserFileTransfer({ingest:async()=>{await slow;return {status:"OK",data:{id:"old"}};}},undefined,undefined,()=>true,
   event=>told.push(event));
 transfer.listen(context);
 context.emit("download",announcedDownload());
 transfer.clear();
 finish();
 await new Promise(resolve=>setTimeout(resolve,20));
 assert.deepEqual(told.at(-1),{sequence:1,phase:"failed",status:"DOWNLOAD_CANCELED"});
});

test("a download is told to the call that began it, not to one that came later or went on beside it",async()=>{
 const context=new EventEmitter(),mine={},other={};
 const transfer=createBrowserFileTransfer({ingest:async(_path,name)=>({status:"OK",data:{id:name}})},undefined,undefined,()=>true);
 transfer.listen(context);
 const from=(page,name)=>context.emit("download",{...announcedDownload(),page:()=>page,suggestedFilename:()=>name});
 // The first call began a download that had not been announced when it was answered.
 const first=transfer.mark();
 transfer.expect(first,mine);
 const second=transfer.mark();
 // A page that was open before sends a file of its own; it answers nobody's expectation.
 from(other,"other-page");
 const later=transfer.mark();
 from(mine,"of-the-first");
 assert.deepEqual((await transfer.settle(first,1000,new Set([other]))).downloads,[{id:"of-the-first"}]);
 assert.deepEqual(await transfer.settle(later,1000),{downloads:[],failures:[],pending:0},"it came during the later call and is not its doing");
 assert.notEqual(second,first);
 from(mine,"of-the-later");
 assert.deepEqual((await transfer.settle(later,1000)).downloads,[{id:"of-the-later"}]);
});

test("one download that is too large ends alone, and one that nobody can measure ends in time",async()=>{
 const context=new EventEmitter(),canceled=[];
 let seen={too_large:["/spool/big"],over:false};
 const coming=name=>{
   let end;
   const over=new Promise((_,reject)=>{end=()=>reject(Error("canceled"));});
   over.catch(()=>{});
   return {_artifact:{_initializer:{absolutePath:"/spool/"+name}},page:()=>null,url:()=>"https://example.test/"+name,suggestedFilename:()=>name,
     path:()=>over,failure:async()=>"canceled",
     // The browser takes its time to remove the file, and it is seen there meanwhile.
     delete:async()=>{await new Promise(resolve=>setTimeout(resolve,400));if(name==="big")seen={too_large:[],over:false};},
     cancel:async()=>{if(!canceled.includes(name))canceled.push(name);end();}};
 };
 const transfer=createBrowserFileTransfer({fileUsage:()=>({}),ingest:async()=>({status:"OK",data:{}})},undefined,
   {checkTemporary:async()=>seen,forgetTemporary(){}},()=>true);
 transfer.listen(context);
 context.emit("download",coming("small"));
 context.emit("download",coming("big"));
 assert.deepEqual(await transfer.settle(0,1200),{downloads:[],failures:["FILE_TOO_LARGE"],pending:1});
 assert.deepEqual(canceled,["big"]);
 seen={too_large:[],over:false,unreadable:true};
 assert.deepEqual((await transfer.settle(0,6000)).failures,["FILE_TOO_LARGE","FILE_QUOTA"]);
 assert.deepEqual(canceled,["big","small"]);
});

test("delayed announcements on one page cannot be assigned by order or swallowed by another tab",async()=>{
 const context=new EventEmitter(),a={},b={};
 const transfer=createBrowserFileTransfer({ingest:async(_path,name)=>({status:"OK",data:{id:name}})},undefined,undefined,()=>true);
 transfer.listen(context);
 const calls=Array.from({length:65},()=>{
  const mark=transfer.mark(a);
  transfer.expect(mark,a);
  return mark;
 });
 assert.equal(new Set(calls).size,65);
 const peer=transfer.mark(b);
 const send=(page,name)=>context.emit("download",{...announcedDownload(),page:()=>page,suggestedFilename:()=>name});
 send(b,"peer");
 assert.deepEqual((await transfer.settle(peer,1000)).downloads,[{id:"peer"}]);
 for(const mark of calls){
  send(a,"unknown");
  const result=await transfer.settle(mark,1000);
  assert.deepEqual(result.downloads,[]);
  assert.deepEqual(result.failures,["OUTCOME_UNVERIFIED"]);
 }
 const fresh=transfer.mark(a);
 send(a,"own");
 assert.deepEqual((await transfer.settle(fresh,1000)).downloads,[{id:"own"}]);
});
