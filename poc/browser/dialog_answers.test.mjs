import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {createDialogControl} from "./dialog_control.mjs";

const dialog=(type,more={})=>({type:()=>type,message:()=>"Really?",defaultValue:()=>"",accept:async()=>{},dismiss:async()=>{},...more});
const tick=()=>new Promise(resolve=>setImmediate(resolve));

test("nothing is called accepted or dismissed that the browser did not do",async()=>{
 const page=new EventEmitter(),control=createDialogControl(page);
 const gone=async()=>{throw Error("no dialog is showing");};
 let confirm;
 page.emit("dialog",dialog("alert",{accept:()=>new Promise(resolve=>{confirm=resolve;})}));
 assert.equal(control.status().recent[0].state,"answering");
 confirm();await tick();await tick();
 assert.equal(control.status().recent[0].state,"auto_accepted");
 page.emit("dialog",dialog("alert",{accept:gone}));
 await tick();await tick();
 assert.equal(control.status().recent[0].state,"failed");
 page.emit("dialog",dialog("confirm",{accept:gone}));
 const {dialog_id}=control.status().pending;
 const answer=await control.respond("accept",dialog_id);
 assert.equal(answer.status,"DIALOG_UNAVAILABLE");
 assert.equal(answer.data.dialog.state,"failed");
 assert.equal(control.status().pending,null);
});

test("failed expiry leaves both interrupted actions accounted for",async()=>{
 const page=new EventEmitter(),control=createDialogControl(page,{timeoutMs:5});
 let finish;
 const first=control.guard(new Promise(resolve=>{finish=resolve;}));
 page.emit("dialog",dialog("confirm",{dismiss:async()=>{throw Error("gone");}}));
 const second=await control.guard(Promise.resolve("second"));
 assert.deepEqual(second,await first);
 await new Promise(resolve=>setTimeout(resolve,25));
 assert.equal(control.status().recent[0].state,"failed");
 assert.equal(control.settled(),false);
 const waiting=control.quiesce().then(value=>{assert.equal(value,"second");});
 await tick();
 assert.equal(control.settled(),false);
 finish("first");await waiting;
 assert.equal(control.settled(),true);
});
