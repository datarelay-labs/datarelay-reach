import {test} from "node:test";
import assert from "node:assert/strict";
import {createBrowserNavigation} from "./playwright_navigation.mjs";

test("browser navigation builds fixed destinations and projects only reviewed visible controls",async()=>{
 const origin="https://fixture.invalid";
 let url=origin+"/home",authed=true,responseCode=200;
 const requests=[];
 const page={url:()=>url,goto:async(destination,options)=>{
   requests.push(destination);
   assert.equal(options.waitUntil,"domcontentloaded");
   url=destination;
   return {ok:()=>responseCode===200,status:()=>responseCode};
 },getByRole:(role,{name,exact})=>{
   assert.equal(exact,true);
   return {count:async()=>role==="button"?1:name==="Timeline"?2:0,isVisible:async()=>role==="button"};
 }};
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:authed}));
 assert.deepEqual(await browser.snapshot(),{status:"OK",data:{surface:"dashboard",controls:["search"]}});
 assert.equal(browser.evaluate,undefined);
 assert.deepEqual(await browser.snapshot({selector:"body"}),{status:"INVALID_INPUT"});
 assert.deepEqual(await browser.navigate({surface:"cases"}),{status:"OK",data:{surface:"cases"}});
 assert.deepEqual(await browser.navigate({surface:"https://other.invalid/"}),{status:"INVALID_INPUT"});
 assert.deepEqual(await browser.navigate({surface:"cases",path:"/login"}),{status:"INVALID_INPUT"});
 url=origin+"/login";
 assert.deepEqual(await browser.snapshot(),{status:"SURFACE_NOT_OBSERVED"});
 authed=false;
 assert.deepEqual(await browser.navigate({surface:"alerts"}),{status:"AUTH_REQUIRED"});
 authed=true;
 responseCode=403;
 assert.deepEqual(await browser.navigate({surface:"alerts"}),{status:"FORBIDDEN"});
 assert.deepEqual(requests,[origin+"/cases",origin+"/alerts"]);
});

test("browser navigation serializes actions and suppresses results after identity loss",async()=>{
 const origin="https://fixture.invalid";
 let complete,authed=true;
 const page={url:()=>origin+"/home",goto:()=>new Promise(resolve=>{complete=resolve;})};
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:authed}));
 const first=browser.navigate({surface:"dashboard"});
 await Promise.resolve();
 assert.deepEqual(await browser.snapshot(),{status:"BROWSER_BUSY"});
 authed=false;
 complete({ok:()=>true,status:()=>200});
 assert.deepEqual(await first,{status:"AUTH_REQUIRED"});
});
