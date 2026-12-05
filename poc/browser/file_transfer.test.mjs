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
