import test from "node:test";
import assert from "node:assert/strict";
import {explained} from "./diagnostic_words.mjs";

// Real use (POC APAC, 2026-12-19): the client saw one read answered HTTP 403 by the upstream and the Core journal had nothing to
// compare it with, because every request diagnostic left the worker as one anonymous "browser_diagnostic" line. A refused
// request now leaves with the same fixed vocabulary as the other explained diagnostics: words and counters, never an address.
const refused={kind:"browser_request",binding:"0123456789abcdef01234567",mode:"AI",method:"GET",path:"route:00ff10aabbccddeeff001122",
 category:"read",destination:"empty",source:"upstream",reason:"http",status:403,ms:41};

test("an upstream refusal leaves the worker as words and counters that name the status and the route alias",()=>{
 assert.deepEqual(explained(refused),{kind:"request_refused",source:"upstream",method:"get",dest:"empty",category:"read",
  asked_as:"ai",status:403,route:0x00ff10,ms:41});
});

test("the kind of answer an upstream refusal was leaves as one word, and an unknown kind is dropped",()=>{
 assert.equal(explained({...refused,reply:"html"}).reply,"html");
 assert.equal(explained({...refused,reply:"json"}).reply,"json");
 assert.equal(explained({...refused,reply:"Bad Kind"}).reply,undefined);
 assert.equal(explained(refused).reply,undefined);
});

test("a request that succeeded, or whose label is a public path, carries no route and no address",()=>{
 assert.equal(explained({...refused,status:200}),null);
 const publicPath=explained({...refused,path:"/api/v1/cases?token=SECRET"});
 assert.ok(publicPath);
 assert.equal(publicPath.route,undefined);
 assert.ok(!JSON.stringify(publicPath).includes("SECRET")&&!JSON.stringify(publicPath).includes("/api"));
});

test("a value that is not a plain word or a safe counter is dropped",()=>{
 const odd=explained({...refused,mode:"Bad Mode",method:"GET /x",ms:-1});
 assert.deepEqual(odd,{kind:"request_refused",source:"upstream",dest:"empty",category:"read",status:403,route:0x00ff10});
});

test("the diagnostics that were explained before are unchanged",()=>{
 assert.deepEqual(explained({kind:"isolation_denied",cause:"scan_deadline",stage:"scan",main:"unresponsive",ms:8254}),
  {kind:"isolation_denied",cause:"scan_deadline",stage:"scan",main:"unresponsive",ms:8254});
 assert.equal(explained({kind:"login_render",reason:"x"}),null);
});

test("every step of a restore leaves as a counter, and a step that did not happen is not there",()=>{
 const steps={kind:"restore_timed",ms:900,launched:500,committed:60,identity:300,handback:4};
 assert.deepEqual(explained({...steps,watched:undefined,url:"https://example.com/"}),steps);
});

test("a renewed sign-in leaves as the product's answer and the seconds it has left, and nothing else",()=>{
 assert.deepEqual(explained({kind:"sign_in_renewed",status:200,left_s:3600,cookie:"SECRET"}),{kind:"sign_in_renewed",status:200,left_s:3600});
});
