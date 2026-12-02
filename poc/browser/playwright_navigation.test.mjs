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
 },locator:()=>({}),getByPlaceholder:()=>({and:()=>({count:async()=>0})}),getByRole:(role,{name,exact})=>{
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

test("browser interaction is limited to reviewed controls, parameters and keys",async()=>{
 const origin="https://fixture.invalid",calls=[];
 const locator={count:async()=>1,click:async options=>calls.push(["click",options.timeout]),
   hover:async()=>calls.push(["hover"]),waitFor:async options=>calls.push(["wait",options.state]),
   fill:async text=>calls.push(["fill",text]),press:async key=>calls.push(["key",key])};
 let url=origin+"/home";
 const page={url:()=>url,getByRole:()=>locator,locator:selector=>{
   assert.equal(selector,'input:is([type="text"],[type="search"],:not([type]))');
   return locator;
 },getByPlaceholder:(label,{exact})=>{
   assert.equal(label,"Content Search");
   assert.equal(exact,true);
   return {and:other=>{assert.equal(other,locator);return locator;}};
 },mouse:{wheel:async(h,v)=>calls.push(["wheel",h,v])}};
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:true}));
 for(const [op,input] of [["click",{control:"search"}],["hover",{control:"search"}],["wait",{control:"search"}],
   ["fill",{control:"content_search",text:"example"}],["search",{control:"content_search",text:"Example alert"}],
   ["keypress",{control:"content_search",key:"Escape"}],["scroll",{pixels:900}]]){
   assert.equal((await browser[op](input)).status,"OK");
 }
 assert.deepEqual(calls,[["click",5000],["hover"],["wait","visible"],["fill","example"],["fill","Example alert"],
   ["key","Enter"],["key","Escape"],["wheel",0,900]]);
 for(const [op,input] of [["click",{control:"selector"}],["click",{control:"search",selector:"body"}],
   ["fill",{control:"search",text:"other"}],["search",{control:"content_search",text:""}],
   ["keypress",{control:"search",key:"Alt+F4"}],["scroll",{pixels:9000}]]){
   assert.equal((await browser[op](input)).status,"INVALID_INPUT");
 }
 url=origin+"/login";
 assert.deepEqual(await browser.fill({control:"content_search",text:"fixture"}),{status:"SURFACE_NOT_OBSERVED"});
 assert.equal(calls.length,8);
});
