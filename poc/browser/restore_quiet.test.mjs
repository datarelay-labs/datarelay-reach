// L1: the decision that turns a series of sign-in scans into "the restored page is free of a login form".
// Real Chromium never produced an inconclusive scan in the fixtures (measured: 0 in ~60 scans under heavy frame and navigation
// churn), so the scripted scans below are the only way to pin the rule down. Only evidence of a credential form fails a restore;
// an inconclusive scan is retried, and the last scan has to be conclusive.
import {test} from "node:test";
import assert from "node:assert/strict";
import {waitUntilQuiet} from "./restore_quiet.mjs";

const quiet={count:0};
const form={count:1};
const loginPage={count:2,denial:{status:"FORBIDDEN"}};
const unproven={denial:{status:"FORBIDDEN",data:{credential_isolation:"unavailable"}}};

async function run(script,{windowMs=2000,pauseMs=500}={}){
 let clock=0,scans=0;
 const calls=[];
 const result=await waitUntilQuiet({
  scan:async()=>{calls.push(clock);const next=script[Math.min(scans,script.length-1)];scans++;return next;},
  settle:async()=>{calls.push("settle");},
  sleep:async ms=>{clock+=ms;},
  now:()=>clock,windowMs,pauseMs});
 return {result,scans,calls};
}

test("a page that stays free of credential fields through the window is quiet",async()=>{
 const {result,scans}=await run([quiet]);
 assert.equal(result,"quiet");
 assert.equal(scans,5,"first scan, then one every 500 ms for 2000 ms");
});

test("a credential field at any point fails, and stops scanning at once",async()=>{
 for(const [script,expectScans] of [[[form],1],[[quiet,form],2],[[quiet,quiet,loginPage],3]]){
  const {result,scans}=await run(script);
  assert.equal(result,false);
  assert.equal(scans,expectScans);
 }
});

test("an inconclusive scan before or inside the window is not evidence of a login form",async()=>{
 assert.equal((await run([unproven,quiet])).result,"quiet","first scan inconclusive");
 assert.equal((await run([quiet,unproven,unproven,quiet])).result,"quiet","inconclusive scans in the middle");
});

test("an inconclusive scan does not hide a form that appears afterwards",async()=>{
 assert.equal((await run([unproven,unproven,form])).result,false);
});

test("the last scan has to be conclusive; a few more are tried, then it fails closed",async()=>{
 assert.equal((await run([quiet,quiet,quiet,quiet,unproven,quiet])).result,"quiet","recovers on an extra scan");
 const never=await run([quiet,unproven]);
 assert.equal(never.result,null,"never conclusive: restore is not trusted, and nobody says that a sign-in form was seen");
 assert.ok(never.scans<=5+3,"bounded: window scans plus three extra");
});

test("a scan that throws fails closed and the wait is bounded",async()=>{
 await assert.rejects(waitUntilQuiet({scan:async()=>{throw Error("page closed");},settle:async()=>{},sleep:async()=>{},now:()=>0,windowMs:2000,pauseMs:500}),/page closed/);
});

const busy={denial:{status:"STILL_LOADING",data:{reason:"page_busy",busy_ms:8257}}},silent={denial:{status:"BROWSER_UNAVAILABLE",data:{reason:"page_unresponsive"}}};
test("a page whose own code holds its thread is not taken for a sign-in form",async()=>{
 for(const held of [busy,silent]){
  assert.equal((await run([held,held,quiet])).result,"quiet","looked at again when it is free");
  assert.equal((await run([quiet,quiet,quiet,quiet,held,quiet])).result,"quiet");
  assert.equal((await run([held,form])).result,false,"a form behind it is still seen");
  assert.equal((await run([held])).result,null,"it could not be told");
 }
});

test("a page that stays busy is not watched beyond the time there is",async()=>{
 let clock=0,scans=0;
 const result=await waitUntilQuiet({scan:async()=>{scans++;clock+=8257;return busy;},settle:async()=>{clock+=3000;},sleep:async ms=>{clock+=ms;},now:()=>clock});
 assert.equal(result,null);
 assert.ok(clock<=35_000,scans+" scans, "+clock+" ms");
});

const blank={count:0,blank:true};
test("a page that has drawn nothing yet proves nothing: it is waited for until it shows something",async()=>{
 const late=[...Array(12).fill(blank),form];
 assert.equal((await run(late)).result,false,"the sign-in drawn after the window is noticed");
 const {result,scans}=await run([...Array(12).fill(blank),quiet]);
 assert.equal(result,"quiet");
 assert.ok(scans>=14,"what is drawn first is looked at again: "+scans);
});

test("a page that never draws anything the scan can name is waited for a bounded time and called what it is",async()=>{
 const {result,scans}=await run([blank]);
 assert.equal(result,"blank","no sign-in form, and nothing that speaks for a sign-in");
 assert.ok(scans<=40,String(scans));
});
