import {credentialFields,protectedBrowserView} from "./playwright_protected_view.mjs";
import {EventEmitter} from "node:events";
import {test} from "node:test";
import assert from "node:assert/strict";
import {browserDiagnosticsFor} from "./playwright_semantics.mjs";
import {createBrowserNavigation as createNavigation,originalDownloadTarget} from "./playwright_navigation.mjs";
import {createCallTiming,finishCallTiming,runCallTiming} from "../mcp/call_timing.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {browserOutcomeReason} from "../mcp/browser_outcome_reason.mjs";
import {publicSiteMatcher} from "./same_site.mjs";
import {createBrowserFileTransfer} from "./file_transfer.mjs";

const createBrowserNavigation=(page,origin,verify,options={})=>{
 return createNavigation(page,origin,verify,{effectGate:createEffectGate(),...options});
};


function pointFixture({framed=false}={}){
 const origin="https://fixture.invalid";
 const binding={viewport:{width:240,height:160},dpr:1,scroll:{x:0,y:0},documentId:1};
 const child={childFrames:()=>[],locator:()=>({count:async()=>0})};
 const children=framed?[child]:[];
 const main={childFrames:()=>children};
 const state={hit:{node:{},control:{matches:()=>false,querySelectorAll:()=>[]},inFrame:framed,enabled:true},boxes:[],failMove:false},calls=[];
 const handle=value=>({
   evaluate:async(fn,arg)=>fn.name==="pointIdentity"?{role:"img",name:"Chart"}:
     fn.name==="readProjection"?{safeName:true}:fn(value,arg?.value??arg),
   asElement:()=>({contentFrame:async()=>null,ownerFrame:async()=>child}),
   value,getProperty:async name=>handle(value[name]),dispose:async()=>{}
 });
 const page=Object.assign(new EventEmitter(),{url:()=>origin+"/chart",ariaSnapshotJSON:async()=>[],
   mainFrame:()=>main,frames:()=>[main,...children],
   locator:selector=>({count:async()=>selector==="iframe, frame"?children.length:state.boxes.length,
     evaluateAll:async(fn)=>fn.name==="credentialGeometry"?state.boxes:4,
     nth:i=>({boundingBox:async()=>state.boxes[i]})}),
   evaluate:async fn=>fn.name==="pointBinding"?structuredClone(binding):0,
   evaluateHandle:async(fn,args)=>{
     if(!state.credentialNode)return handle(state.hit);
     const prior=globalThis.document;
     globalThis.document={elementFromPoint:()=>state.credentialNode};
     try{return handle(fn(args));}
     finally{globalThis.document=prior;}
   },
   mouse:{
     move:async(x,y)=>{
       calls.push(["move",x,y]);
       if(state.failMove&&calls.some(call=>call[0]==="down"))throw Error("Renderer failed during the drag");
     },
     down:async()=>calls.push(["down"]),
     up:async()=>calls.push(["up"])
   }});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate()});
 const observe=async()=>({revision:(await ui.observe({view:"compact"})).data.revision,x:20,y:30,kind:"click"});
 return {binding,state,calls,ui,observe,page,child,children};
}

test("point actions reject stale bindings and malformed or out-of-range points before dispatch",async()=>{
 const {binding,ui,calls,observe}=pointFixture();
 let point=await observe();
 await observe();
 const stale=async input=>{
   const result=await ui.act_point(input);
   assert.equal(result.status,"STALE_REFERENCE");
   assert.match(result.data.hint,/reobserve/iu);
 };
 await stale(point);
 for(const mutate of [
   ()=>binding.viewport.width++,()=>binding.dpr++,()=>binding.scroll.y+=120,()=>binding.documentId++
 ]){
   point=await observe();
   mutate();
   await stale(point);
 }
 point=await observe();
 for(const changes of [{kind:"scroll"},{x:3.5},{y:"2"},{frame:[]},{ref:point.revision},
   {to:{x:2,y:2}},{kind:"drag"},{kind:"drag",to:{x:2,y:3,extra:true}},
   {x:-1},{y:binding.viewport.height},{x:binding.viewport.width},{kind:"drag",to:{x:240,y:160}}])
   assert.equal((await ui.act_point({...point,...changes})).status,"INVALID_INPUT",JSON.stringify(changes));
 assert.deepEqual(calls,[]);
});

test("framed point actions require the hit document and tolerate unrelated frame navigation",async()=>{
 const {page,child,children,ui,calls,observe}=pointFixture({framed:true});
 const point={...await observe(),kind:"hover"};
 const ad={childFrames:()=>[],locator:()=>({count:async()=>0})};
 children.push(ad);
 page.emit("frameattached",ad);
 page.emit("framenavigated",ad);
 assert.equal((await ui.act_point(point)).status,"OK");
 assert.deepEqual(calls,[["move",20,30]]);
 page.emit("framenavigated",child);
 assert.equal((await ui.act_point(point)).status,"STALE_REFERENCE");
 assert.deepEqual(calls,[["move",20,30]]);
});

test("point actions refuse credential hits and overlay boxes without echoing data",async()=>{
 const {state,ui,calls,observe}=pointFixture();
 const point=await observe();
 state.credentialNode={matches:selector=>selector.includes('input[type="password"]'),
   closest:()=>null,getRootNode:()=>({}),value:"fixture-secret"};
 assert.deepEqual(await ui.act_point(point),{status:"FORBIDDEN"});
 delete state.credentialNode;
 state.boxes=[{x:20,y:30,width:50,height:20}];
 assert.deepEqual(await ui.act_point(point),{status:"FORBIDDEN"});
 assert.deepEqual(calls,[]);
});

test("point drag releases the button after a failed move and batch dispatches without replay",async()=>{
 const {state,ui,calls,observe}=pointFixture();
 const point=await observe();
 state.failMove=true;
 const args={...point,kind:"drag",to:{x:100,y:110}};
 const result=await ui.batch({steps:[{op:"act_point",args},{op:"act_point",args:point}]});
 assert.equal(result.status,"PARTIAL");
 assert.equal(result.data.stop_reason,"OUTCOME_UNVERIFIED");
 assert.deepEqual(calls,[["move",20,30],["down"],["move",30,40],["move",20,30],["up"]]);
 state.failMove=false;
 calls.length=0;
 const fresh=await observe();
 const success=await ui.batch({steps:[{op:"act_point",args:{...fresh,kind:"hover"}}]});
 assert.equal(success.data.complete,true);
 assert.equal(success.data.results[0].data.outcome_facts.dispatched,true);
 assert.deepEqual(calls,[["move",20,30]]);
});

test("universal snapshot projects a mixed page and stays observable when a frame cannot be enumerated",async()=>{
 const origin="https://fixture.invalid";
 let credential=false,enumerable=true;
 const box={x:1,y:1,width:120,height:25};
 const page={url:()=>origin+"/preferences",evaluate:async()=>12,mainFrame:()=>main,frames:()=>[main],
  locator:selector=>selector==="iframe, frame"?{count:async()=>Number(!enumerable)}:
   {count:async()=>Number(credential),evaluateAll:async(_fn,limit)=>typeof limit==="number"?[box]:4},
  ariaSnapshotJSON:async()=>[{role:"heading",name:"Preferences"},...(credential?
   [{role:"textbox",name:"private label",text:"private value",box}]:[])]};
 const main={childFrames:()=>[]};
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate(),artifacts:{},captureAllowed:()=>true});
 const snapshot=await browser.snapshot();
 assert.equal(snapshot.status,"OK");
 assert.equal(snapshot.data.surface,"page");
 assert.ok(snapshot.data.items.some(item=>item.name==="Preferences"));
 credential=true;
 const mixed=await browser.snapshot();
 assert.equal(mixed.status,"OK");
 assert.equal(mixed.data.credential_fields,1);
 assert.deepEqual(mixed.data.items.filter(item=>item.credential),[{role:"textbox",credential:true,box}]);
 assert.doesNotMatch(JSON.stringify(mixed),/private label|private value/u);
 enumerable=false;
 const partial=await browser.snapshot();
 assert.equal(partial.status,"OK",JSON.stringify(partial));
 assert.equal(partial.data.credential_fields,1);
 assert.deepEqual(partial.data.items.filter(item=>item.credential),[{role:"textbox",credential:true,box}]);
 assert.doesNotMatch(JSON.stringify(partial),/private label|private value/u);
});

test("browser navigation serializes actions and suppresses results after identity loss",async()=>{
 const origin="https://fixture.invalid";
 const started=Promise.withResolvers(), completion=Promise.withResolvers();
 let authed=true;
 const page={url:()=>origin+"/home",goto:()=>{started.resolve();return completion.promise;}};
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:authed}));
 const first=browser.navigate({surface:"page",path:"/cases"});
 await started.promise;
 const reading=browser.snapshot();
 assert.equal((await browser.navigate({surface:"page",path:"/other"})).status,"BROWSER_BUSY");
 authed=false;
 completion.resolve({ok:()=>true,status:()=>200});
 assert.deepEqual(await first,{status:"AUTH_REQUIRED"});
 assert.deepEqual(await reading,{status:"AUTH_REQUIRED"});
});

test("semantic observation and inspection expose ordinary values and exclude verification codes",async()=>{
 const origin="https://fixture.invalid";
 const mainFrame={},box={x:1,y:1,width:100,height:24};
 let value="Open cases",autocomplete=null;
 const control={
   tagName:"INPUT",get value(){return value;},isConnected:true,
   getAttribute:name=>name==="aria-label"?"Filter":null,
   closest:selector=>autocomplete&&selector.includes('[autocomplete="one-time-code"]')?control:null,
   matches:()=>false,labels:[],getRootNode:()=>({}),
 };
 const element={evaluate:async(fn,options)=>fn(control,options),ownerFrame:async()=>mainFrame,dispose:async()=>{}};
 const refLocator={count:async()=>1,isVisible:async()=>true,elementHandle:async()=>element,evaluate:element.evaluate};
 const page={url:()=>origin+"/report",evaluate:async()=>12,mainFrame:()=>mainFrame,
   locator:selector=>selector==="aria-ref=e1"?refLocator:{count:async()=>Number(!!control.closest(selector)),
     evaluateAll:async(_fn,limit)=>typeof limit==="number"?[box]:4},
   ariaSnapshotJSON:async()=>[{role:"searchbox",name:"Filter",ref:"e1",text:value,box}]};
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 const observed=await browser.observe({view:"interactive"});
 assert.equal(observed.status,"OK");
 const {revision,items:[item]}=observed.data;
 assert.equal(item.value,"Open cases");
 assert.equal(Object.hasOwn(item,"text"),false);
 value="Closed cases";
 const input={revision,ref:item.ref};
 assert.equal((await browser.inspect_ref(input)).data.value,"Closed cases");
 autocomplete="one-time-code";
 assert.deepEqual(await browser.inspect_ref(input),{status:"STALE_REFERENCE",data:{reason:"element_changed"}});
 const mixed=await browser.observe({view:"interactive"});
 assert.equal(mixed.data.credential_fields,1);
 assert.deepEqual(mixed.data.items,[{role:"textbox",credential:true,box}]);
});

test("capture and preview return the browser rendering unmodified and store only after identity recheck",async()=>{
 const origin="https://fixture.invalid",calls=[];
 const png=Buffer.from("fixture PNG");
 let guarded=true,credentialFields=0,reported=0;
 const locator={count:async()=>1,boundingBox:async()=>({width:30,height:30}),screenshot:async options=>{
   calls.push(["element",options]);return png;
 }};
 const page={url:()=>origin+"/home",viewportSize:()=>({width:640,height:480}),evaluate:async()=>({x:0,y:0}),
   getByRole:()=>locator,locator:query=>({count:async()=>query==="iframe, frame"?0:credentialFields}),
   mainFrame:()=>({childFrames:()=>[]}),frames:()=>[],
   screenshot:async options=>{calls.push(["viewport",options]);return png;}};
 const artifacts={store:(bytes,surface,...rest)=>{
   reported++;
   assert.equal(bytes,png);
   assert.equal(surface,"page");
   assert.equal(rest.some(value=>value&&typeof value==="object"&&Object.hasOwn(value,"mask")),false,"no masking arguments are passed to the store");
   return {status:"OK",data:{id:"opaque"}};
 }};
 const verify=async()=>({authenticated:guarded});
 const browser=createBrowserNavigation(page,origin,verify,{captureAllowed:surface=>surface==="page",artifacts});
 assert.deepEqual(await browser.capture({kind:"viewport"}),{status:"OK",data:{id:"opaque"}});
 assert.deepEqual((await browser.preview({})).data,{surface:"page",width:640,height:480});
 assert.deepEqual(calls.map(([kind,options])=>[kind,options.type,options.scale,Object.hasOwn(options,"mask")]),[
   ["viewport","png","device",false],["viewport","jpeg","css",false]
 ]);
 assert.deepEqual(await browser.capture({kind:"element",control:"body"}),{status:"INVALID_INPUT"});
 credentialFields=1;
 assert.equal((await browser.capture({kind:"viewport"})).status,"OK","a page with credential-type fields is rendered as it is");
 const universal=createBrowserNavigation(page,origin,verify,{captureAllowed:()=>true,artifacts});
 assert.equal((await universal.capture({kind:"viewport"})).status,"OK");
 const preview=await universal.preview({});
 assert.equal(preview.status,"OK");
 assert.deepEqual(Object.keys(preview.data).sort(),["height","surface","width"]);
 assert.equal(Object.hasOwn(calls.at(-1)[1],"mask"),false);
 credentialFields=0;
 page.screenshot=async()=>{guarded=false;return png;};
 assert.deepEqual(await browser.capture({kind:"viewport"}),{status:"AUTH_REQUIRED"});
 assert.equal(reported,3);
 const disabled=createBrowserNavigation(page,origin,async()=>({authenticated:true}));
 assert.deepEqual(await disabled.capture({kind:"viewport"}),{status:"FORBIDDEN"});
});

test("capture rejects a document switch during the screenshot even on the same surface",async()=>{
 const origin="https://fixture.invalid";
 let url=origin+"/cases/case-detail/case-1",next=origin+"/cases/case-detail/case-2";
 const main={childFrames:()=>[]};
 const page=Object.assign(new EventEmitter(),{url:()=>url,locator:()=>({count:async()=>0}),viewportSize:()=>({width:640,height:480}),
   mainFrame:()=>main,frames:()=>[main],
   screenshot:async()=>{url=next;page.emit("framenavigated",main);return Buffer.from("fixture");}});
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{
   captureAllowed:()=>true,artifacts:{store:()=>assert.fail("a changed document cannot be stored")}
 });
 // The page went on to another view of the same product: nobody forbade the picture, it can be taken once the page is there.
 const moved={status:"STILL_LOADING",data:{reason:"document_changed"}};
 assert.deepEqual(await browser.capture({kind:"viewport"}),moved);
 url=origin+"/cases/case-detail/case-1";
 assert.deepEqual(await browser.preview({}),moved);
 // Where the page may not be shown, that is still what is said.
 url=origin+"/cases/case-detail/case-1";next="https://other.invalid/cases";
 assert.deepEqual(await browser.capture({kind:"viewport"}),{status:"FORBIDDEN"});
});

test("a typed browser batch stops dispatching steps after its shared deadline",async t=>{
 const origin="https://fixture.invalid";
 let elapsed=0,url=origin+"/home";
 t.mock.method(performance,"now",()=>elapsed);
 const destinations=[];
 const page={url:()=>url,goto:async(destination,options)=>{
   destinations.push(destination);
   assert.equal(options.timeout,15000);
   url=destination;
   elapsed=31000;
   return {ok:()=>true,status:()=>200};
 }};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}));
 const result=await ui.batch({steps:[
   {op:"navigate",args:{surface:"page",path:"/cases"}},
   {op:"navigate",args:{surface:"page",path:"/alerts"},expect:{surface:"page"}}
 ]});
 assert.equal(result.status,"PARTIAL");
 assert.deepEqual([result.data.complete,result.data.stopped_at,result.data.stop_reason,result.data.not_executed],[false,1,"DEADLINE_REACHED",1]);
 assert.deepEqual(result.data.results.map(step=>[step.op,step.status]),[["navigate","OK"]]);
 assert.equal(result.data.results[0].data.surface,"page");
 assert.deepEqual(destinations,[origin+"/cases"]);
 assert.equal((await ui.navigate({surface:"page",path:"/home"})).status,"OK");
 assert.deepEqual(destinations,[origin+"/cases",origin+"/home"]);
});

test("explicit navigation reports a refused document as a sanitized request failure without disclosing query values",async()=>{
 const origin="https://fixture.invalid";
 let url=origin+"/home";
 const attempts=[];
 const page={url:()=>url,goto:async destination=>{
   attempts.push(destination);
   if(destination.endsWith("/home")){url=destination;return {ok:()=>true,status:()=>200};}
   url=destination;
   return {ok:()=>false,status:()=>403,url:()=>destination};
 }};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}));
 const result=await ui.navigate({surface:"page",path:"/cases?secret=hidden"});
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.request_failures,[{source:"upstream",status:403,category:"navigation"}]);
 assert.equal(result.data.diagnostic_scope,"this_request");
 assert.equal(JSON.stringify(result).includes("hidden"),false);
 const fixed=await ui.navigate({surface:"page",path:"/cases"});
 assert.deepEqual(fixed.data.request_failures,[{source:"upstream",status:403,category:"navigation"}]);
 assert.equal(url,origin+"/cases","the refused page is reported, not silently replaced");
});

test("incomplete readiness reports recent background denials and does not claim causality",async()=>{
 const origin="https://fixture.invalid",gate=createEffectGate();
 const absent={count:async()=>0,evaluateAll:async()=>[]};
 const page={url:()=>origin+"/home",locator:()=>absent,
   getByRole:()=>({filter:()=>({...absent,and:()=>absent})})};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:gate});
 const request={method:"GET",url:new URL("/api/data?cust_id=private",origin),fetchDest:"empty",fetchSite:"same-origin"};
 assert.equal(gate.armed(),false);
 assert.equal(gate.allow(request),false);
 const args={target:{surface:"page"},witnesses:[{role:"heading",name:"Results"}],wait_ms:0};
 const result=await ui.ready(args);
 assert.equal(result.status,"EFFECT_BLOCKED");
 assert.equal(result.data.state,"PARTIAL");
 assert.equal(result.data.diagnostic_scope,"since_previous_operation");
 assert.match(result.data.blocked[0].path,/^route:[a-f0-9]{24}$/u);
 assert.equal(JSON.stringify(result).includes("private"),false);
 assert.equal((await ui.ready(args)).data.state,"PARTIAL");
 assert.equal(gate.allow(request),false);
 ui.clearClientState();
 const cleared=await ui.ready(args);
 assert.equal(cleared.status,"OK");
 assert.equal(cleared.data.state,"PARTIAL");
 assert.equal(cleared.data.blocked,undefined);
});

test("partial readiness distinguishes recent upstream and policy failures without replay",async()=>{
 const origin="https://fixture.invalid",gate=createEffectGate(),absent={count:async()=>0,evaluateAll:async()=>[]};
 const failures=[{mode:"HUMAN_VERIFIED",source:"policy",status:403,category:"read"},
   {mode:"AI",source:"upstream",status:403,category:"read"}];
 let navigations=0;
 const page={url:()=>origin+"/home",goto:async()=>{navigations++;},locator:()=>absent,
   getByRole:()=>({filter:()=>({...absent,and:()=>absent})})};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:gate,requestFailures:()=>failures.splice(0)});
 const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Results"}],wait_ms:0};
 const result=await ui.ready(input);
 assert.equal(result.status,"OK");
 assert.equal(result.data.state,"PARTIAL");
 assert.deepEqual(result.data.request_failures.map(x=>x.source),["policy","upstream"]);
 assert.equal(result.data.diagnostic_scope,"since_previous_operation");
 assert.equal((await ui.ready(input)).data.request_failures,undefined);
 failures.push({mode:"AI",source:"policy",status:403,category:"read"});
 ui.clearClientState();
 assert.equal((await ui.ready(input)).data.request_failures,undefined);
 assert.equal(navigations,0);
});

// A gateway-refused request is reported as EFFECT_BLOCKED for compatibility. The result also says whether only
// reads were denied (the action itself may have been delivered and a page may have loaded) or an effect was blocked.
test("blocked-request reports separate denied reads from blocked effects without changing the status contract",async()=>{
 const origin="https://fixture.invalid";
 const absent={count:async()=>0,evaluateAll:async()=>[]};
 const page={url:()=>origin+"/home",locator:()=>absent,getByRole:()=>({filter:()=>({...absent,and:()=>absent})})};
 const args={target:{surface:"page"},witnesses:[{role:"heading",name:"Results"}],wait_ms:0};
 const read={method:"GET",url:new URL("/api/data?cust_id=private",origin),fetchDest:"empty",fetchSite:"same-origin"};
 const effect={method:"POST",url:new URL("/api/data",origin),fetchDest:"empty",fetchSite:"same-origin",body:Buffer.from('{"private":1}')};
 for(const [requests,kind,counts] of [[[read],"READ_DENIED",{effect:0,read:1,render:0,navigation:0}],
    [[effect],"EFFECT_BLOCKED",{effect:1,read:0,render:0,navigation:0}],
    [[read,effect],"MIXED",{effect:1,read:1,render:0,navigation:0}]]){
   const gate=createEffectGate();
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:gate});
   for(const request of requests)assert.equal(gate.allow(request),false);
   const result=await ui.ready(args);
   assert.equal(result.status,"EFFECT_BLOCKED",kind);
   assert.deepEqual(result.data.denial,{kind,source:"GATEWAY_POLICY",counts},kind);
   assert.equal(JSON.stringify(result).includes("private"),false,kind);
 }
});

test("universal navigation accepts pinned absolute URLs and rejects foreign or ambiguous addresses",async()=>{
 const origin="https://fixture.invalid",requests=[];
 let current=origin+"/";
 const page={url:()=>current,goto:async destination=>{
  requests.push(destination);
  current=destination;
  return {ok:()=>true,status:()=>200};
 }};
 const browser=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate()});
 const target={surface:"page",url:origin+"/preferences?mode=compact"};
 assert.deepEqual(await browser.navigate(target),{status:"OK",data:{surface:"page"}});
 assert.deepEqual(await browser.navigate({...target,url:"https://another.invalid/preferences"}),
  {status:"INVALID_INPUT",data:{field:"url",reason:"not_on_this_site"}});
 // One address, given once: which of the two is too much is said.
 assert.deepEqual(await browser.navigate({...target,path:"/preferences"}),{status:"INVALID_INPUT",data:{effect:"none",field:"url",reason:"either_path_or_url"}});
 assert.deepEqual(await browser.navigate({surface:"page",url:origin+"/#/cases"}),{status:"INVALID_INPUT",data:{effect:"none",field:"url",reason:"the_part_after_the_hash_is_not_taken"}});
 for(const invalid of [
  {...target,url:"https://user@fixture.invalid/preferences"},
  {...target,url:"//fixture.invalid/preferences"}
 ])assert.deepEqual(await browser.navigate(invalid),{status:"INVALID_INPUT"});
 assert.deepEqual(requests,[target.url]);
});

test("universal readiness reports a stalled region even when the shell witness matches",async()=>{
 const found={count:async()=>1,evaluateAll:async()=>true},origin="https://fixture.invalid";
 let busy=true;
 const page={url:()=>origin+"/",getByRole:()=>({filter:()=>({...found,and:()=>found})}),
   locator:selector=>({count:async()=>0,...(selector==='[aria-busy="true"]:visible'?
     {evaluateAll:async()=>busy?[{role:"region",name:"Data"}]:[]}:{})})};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate()});
 const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Shell"}],wait_ms:25};
 const pending=await ui.ready(input);
 assert.equal(pending.status,"OK");
 assert.equal(pending.data.state,"PARTIAL");
 assert.deepEqual(pending.data.busy_regions,[{role:"region",name:"Data"}]);
 assert.deepEqual(pending.data.witnesses_matched,input.witnesses);
 assert.ok(pending.data.elapsed_ms>=25);
 busy=false;
 assert.equal((await ui.ready(input)).data.state,"READY");
});

test("universal action validation rejects unlisted kinds before direct or batched dispatch",async()=>{
 const origin="https://fixture.invalid";
 const ui=createBrowserNavigation({url:()=>origin+"/"},origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate()});
 for(const kind of ["upload","request_upload","request_effect","execute_effect","unknown"]){
  const args={kind,ref:"a".repeat(36),revision:"b".repeat(36),
    ...(["request_effect","execute_effect"].includes(kind)?{effect_id:"fixture"}:{})};
  assert.deepEqual(await ui.act_ref(args),{status:"INVALID_INPUT"},kind);
  assert.deepEqual(await ui.batch({steps:[{op:"act_ref",args}]}),{status:"INVALID_INPUT"},kind);
 }
});

test("return navigation requires final authorization and never restores an external URL",async()=>{
 const origin="https://fixture.invalid",external="https://external.invalid/";
 let current=external,redirect=true;
 const visited=[];
 const page={url:()=>current,goto:async url=>{
   visited.push(url);
   current=redirect?"https://another.invalid/":url;
   return {ok:()=>true,status:()=>200};
 }};
 const verify=async()=>({authenticated:new URL(current).origin===origin});
 const options={effectGate:createEffectGate()};
 const input={surface:"page",url:origin+"/home"};
 const withoutRecovery=createBrowserNavigation(page,origin,verify,options);
 assert.deepEqual(await withoutRecovery.navigate(input),{status:"AUTH_REQUIRED"});
 const browser=createBrowserNavigation(page,origin,verify,{...options,navigationRecoverable:()=>true});
 assert.deepEqual(await browser.batch({steps:[{op:"navigate",args:input}]}),{status:"AUTH_REQUIRED"});
 assert.deepEqual(await browser.navigate(input),{status:"AUTH_REQUIRED"});
 redirect=false;
 assert.deepEqual(await browser.navigate(input),{status:"OK",data:{surface:"page"}});
 assert.deepEqual(visited,[input.url,input.url]);
});

test("universal readiness waits for tracked mutations and requests after witnesses match",async()=>{
 const origin="https://fixture.invalid",found={count:async()=>1,evaluateAll:async()=>true};
 const events=new EventEmitter();
 let idle=0;
 const page=Object.assign(events,{url:()=>origin+"/",
  evaluate:async expression=>({
    origin:1,count:1,idle,loading:false,
    ...(expression.includes("requestAnimationFrame")?{surface:{document:true,stable:idle>0}}:{})
  }),
  getByRole:()=>({filter:()=>({...found,and:()=>found})}),
  locator:()=>({count:async()=>0,evaluateAll:async()=>[]})});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate()});
 const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Shell"}],wait_ms:25};
 assert.equal((await ui.ready(input)).data.state,"STILL_LOADING");
 idle=1000;
 const request={resourceType:()=>"fetch"};
 events.emit("request",request);
 assert.equal((await ui.ready(input)).data.state,"STILL_LOADING");
 events.emit("requestfinished",request);
 const ready=ui.ready({...input,wait_ms:300,quiet_ms:75});
 const child={};
 const churn=setTimeout(()=>{
   events.emit("frameattached",child);
   events.emit("framenavigated",child);
   events.emit("framedetached",child);
 },25);
 try{assert.equal((await ready).data.state,"READY");}finally{clearTimeout(churn);}
 assert.deepEqual(await ui.ready({...input,quiet_ms:2001}),{status:"INVALID_INPUT"});
});

const elsewhere="this is not the page that was asked for: observe it and see where it is";
test("generic navigation refusal reports the actual URL without reloading the source",async()=>{
 const origin="https://fixture.invalid",foreign="https://other.invalid/refused",visited=[];
 let current=origin+"/home";
 const page={url:()=>current,goto:async address=>{
   visited.push(address);
   current=address.endsWith("/destination")?foreign+"?code=fixture-canary#token":address;
   return {ok:()=>true,status:()=>200};
 }};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate()});
 assert.deepEqual(await ui.navigate({surface:"page",path:"/destination"}),
  {status:"SURFACE_NOT_OBSERVED",data:{url_after:foreign,progress:{command:"sent",address:"unknown",document:"unknown",screen:"unknown",data:"unknown",next:elsewhere}}});
 // The page left the permitted destination set, so the previously authorized document is revisited once.
 assert.equal(current,origin+"/home");
 assert.deepEqual(visited,[origin+"/destination",origin+"/home"]);
});

test("generic actions report route, document and no-op facts and verify selection state",async()=>{
 const origin="https://fixture.invalid",page=new EventEmitter(),frame={};
 const box={x:1,y:1,width:100,height:24};
 let current=origin+"/home",epoch=1,count=0,role="button",selected=false,dispatch=()=>{};
 const element={
  ownerFrame:async()=>frame,dispose:async()=>{},isEnabled:async()=>true,
  click:async()=>dispatch(),selectOption:async()=>["second"],
  evaluate:async(fn,value)=>value==="tab"?selected:fn({localName:"select",isConnected:true,selectedOptions:[{label:"First"}]},value)
 };
 Object.assign(page,{url:()=>current,mainFrame:()=>frame,
  evaluate:async code=>{
   const frames=typeof code==="string"&&code.includes("requestAnimationFrame");
   if(frames)await new Promise(resolve=>setImmediate(resolve));
   return {origin:epoch,documentUrl:current,count,idle:1000,loading:false,
    ...(frames?{surface:{document:true,stable:true}}:{})};
  },
  locator:selector=>selector==="aria-ref=e1"?{count:async()=>1,isVisible:async()=>true,elementHandle:async()=>element,evaluate:async()=>null}:{count:async()=>0},
  ariaSnapshotJSON:async()=>[{role,name:"Fixture control",ref:"e1",box}]});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate()});
 async function act(kind,extra={}){
  const result=await ui.observe({view:"interactive"});
  return ui.act_ref({kind,revision:result.data.revision,ref:result.data.items[0].ref,...extra});
 }
 const noop=await act("click");
 assert.equal(noop.status,"OK");
 assert.equal(noop.data.outcome,"DISPATCHED");
 const {waited_ms,...stable}=noop.data.outcome_facts;
 assert.ok(waited_ms>=0);
 assert.deepEqual(stable,{document_changed:false,route_changed:false,dom_changed:false,loading:false,
  url_before:current,url_after:current,http_status:null});
 role="tab";
 dispatch=()=>{current=origin+"/spa";selected=true;count++;page.emit("framenavigated",frame);};
 const route=await act("select");
 assert.equal(route.status,"OK");
 assert.equal(route.data.outcome,"TAB_SELECTED");
 assert.equal(route.data.outcome_facts.route_changed,true);
 assert.equal(route.data.outcome_facts.document_changed,false);
 assert.equal(route.data.outcome_facts.dom_changed,true);
 assert.equal(route.data.outcome_facts.selected_confirmed,true);
 role="button";
 dispatch=()=>{
  const response=(url,status,owner=frame,headers={})=>page.emit("response",{
   url:()=>url,status:()=>status,headers:()=>headers,
   request:()=>({isNavigationRequest:()=>true,resourceType:()=>"document",frame:()=>owner})
  });
  response(origin+"/redirect",302,frame,{location:"/new"});
  current=origin+"/new";
  response(current,418);
  response(current,503,{});
  epoch++;
  page.emit("framenavigated",frame);
 };
 const full=await act("click");
 assert.equal(full.status,"OK");
 assert.equal(full.data.outcome_facts.document_changed,true);
 assert.equal(full.data.outcome_facts.route_changed,false);
 assert.equal(full.data.outcome_facts.http_status,418);
 role="combobox";
 const contradicted=await act("choose",{text:"Second"});
 assert.equal(contradicted.status,"OUTCOME_UNVERIFIED");
 assert.equal(contradicted.data.outcome_facts.selected_confirmed,false);
 assert.equal(page.listenerCount("request"),1);
 page.emit("close");
 assert.equal(page.listenerCount("request"),0);
});

test("unnamed semantic controls retain state and get bounded DOM hints",async()=>{
 const origin="https://fixture.invalid",box={x:1,y:2,width:35,height:22};
 const titles=["Title control "+"x".repeat(130),"ARIA control","SVG control"];
 const page={url:()=>origin+"/preferences",evaluate:async()=>12,locator:selector=>{
   const match=/^aria-ref=e([1-3])$/u.exec(selector);
   if(!match)return {count:async()=>0};
   const index=Number(match[1])-1;
   const node={closest:()=>null,getAttribute:name=>
     index===0&&name==="title"||index===1&&name==="aria-label"?titles[index]:null,
     querySelector:()=>index===2?{textContent:titles[index]}:null};
   return {evaluate:async(fn,args)=>fn(node,args)};
 },ariaSnapshotJSON:async()=>titles.map((_,index)=>({role:"button",ref:"e"+(index+1),box,disabled:index===0}))};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate()});
 const result=await ui.observe({view:"interactive"});
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.items.map(item=>item.label_hint),titles.map(label=>label.slice(0,120)));
 assert.ok(result.data.items.every(item=>item.ref&&item.name===undefined));
 assert.deepEqual(result.data.items[0].box,box);
 assert.equal(result.data.items[0].disabled,true);
});

const adaptiveOrigin="https://fixture.invalid";
const opaqueToken="12345678-1234-1234-1234-123456789abc";
const adaptiveUi=(page,options={})=>createBrowserNavigation(page,adaptiveOrigin,async()=>({authenticated:true}),
 {effectGate:createEffectGate(),...options});

test("adaptive observe validates view-specific inputs before dispatch",async()=>{
 const page={url:()=>adaptiveOrigin+"/home"};
 const refuse=async()=>({authenticated:false});
 const universal=adaptiveUi(page);
 const valid=[
   {view:"compact"},{view:"interactive",since:opaqueToken},{view:"interactive",cursor:opaqueToken},{view:"compact",cursor:opaqueToken},
   {view:"overview"},{view:"content"},{view:"content",links:true},{view:"content",revision:opaqueToken,offset:0,links:false},
   {view:"rows"},{view:"rows",table:2,row_cursor:opaqueToken,limit:200},
   {view:"region",ref:opaqueToken,revision:opaqueToken}
 ];
 const rejected=[
   null,{},{view:["overview"]},{view:"detail"},{view:"compact",since:opaqueToken,cursor:opaqueToken},{view:"compact",cursor:"bad"},
   {view:"interactive",since:opaqueToken,cursor:opaqueToken},{view:"interactive",cursor:"bad"},{view:"overview",since:opaqueToken},{view:"content",offset:0},
   {view:"content",offset:-1,revision:opaqueToken},{view:"content",limit:200},{view:"content",revision:null},
   {view:"content",links:"yes"},{view:"rows",links:true},{view:"region",ref:opaqueToken,revision:opaqueToken,links:false},
   {view:"rows",table:0.5},{view:"rows",table:-1},{view:"rows",row_cursor:50},{view:"rows",limit:0},
   {view:"rows",limit:201},{view:"rows",revision:opaqueToken},{view:"region",ref:opaqueToken},
   {view:"region",ref:opaqueToken,revision:opaqueToken,offset:0},{view:"region",revision:opaqueToken},
   {view:"overview",unknown:true},{view:"__proto__"}
 ];
 for(const input of rejected)assert.deepEqual(await universal.observe(input),{status:"INVALID_INPUT"},JSON.stringify(input));
 const unauthenticated=createBrowserNavigation(page,adaptiveOrigin,refuse,
   {effectGate:createEffectGate()});
 for(const input of valid)assert.deepEqual(await unauthenticated.observe(input),{status:"AUTH_REQUIRED"},JSON.stringify(input));
});

test("universal snapshot measures budget and skips AX above the configurable DOM threshold",async()=>{
 let nodes=501,snapshots=0,budget,timeout=true;
 const page={url:()=>adaptiveOrigin+"/home",locator:()=>({count:async()=>0,evaluate:async()=>[]}),evaluate:async()=>nodes,
   evaluateHandle:async()=>({getProperties:async()=>new Map([[],{ended:null,omitted:{shadow:0,large:0}}].map((value,index)=>
     [String(index),{jsonValue:async()=>value,asElement:()=>null,dispose:async()=>{}}])),dispose:async()=>{}}),
   async ariaSnapshotJSON(options){
     snapshots++;
     budget=options.timeout;
     if(timeout)throw Object.assign(new Error("fixture canary error"),{name:"TimeoutError"});
     return [{role:"heading",name:"Fixture"}];
   }};
 for(const [key,values] of Object.entries({snapshotBudgetMs:[999,30001,1000.5,null],compactBudgetMs:[999,30001,1000.5,null],denseNodeThreshold:[499,200001,500.5,null]}))
   for(const value of values)assert.throws(()=>adaptiveUi(page,{[key]:value}),new RegExp(key));
 const ui=adaptiveUi(page,{denseNodeThreshold:500,snapshotBudgetMs:1000});
 for(const view of ["interactive","compact"]){
   const dense=await ui.observe({view});
   assert.equal(dense.status,"OK");
   assert.deepEqual(dense.data.items,[]);
   assert.equal(dense.data.reason,view==="interactive"?"viewport_scope":"dense_page");
   assert.equal(dense.data.truncated,true);
   assert.equal(dense.data.next_cursor,null);
   if(view==="compact")assert.equal(dense.data.snapshot_ms,0);
   assert.equal(dense.data.counts.dom_nodes,501);
   assert.match(dense.data.hint,view==="interactive"?/browser_scroll/u:/use overview, rows, content or region/u);
 }
 assert.equal(snapshots,0);
 nodes=500;
 const timed=await ui.observe({view:"interactive",since:opaqueToken});
 assert.equal(timed.status,"OK");
 assert.equal(timed.data.reason,"snapshot_budget");
 assert.equal(timed.data.truncated,true);
 assert.equal(timed.data.format,"full");
 assert.ok(Number.isInteger(timed.data.snapshot_ms));
 assert.doesNotMatch(JSON.stringify(timed),/fixture canary error/u);
 assert.equal(snapshots,1);
 assert.equal(budget,1000);
 nodes=6001;
 const defaultUi=adaptiveUi(page);
 assert.equal((await defaultUi.observe({view:"compact"})).data.reason,"dense_page");
 nodes=6000;
 timeout=false;
 const observed=await defaultUi.observe({view:"compact"});
 assert.equal(observed.data.truncated,false);
 assert.equal(observed.data.items[0].name,"Fixture");
 assert.equal(budget,8000);
});

test("the compact time budget counts the projection, not the accessibility snapshot that precedes it",async()=>{
 // A slow snapshot (1.2 s) that is still inside the overall snapshot budget must not leave nothing of a 1 s compact budget.
 const page={url:()=>adaptiveOrigin+"/home",locator:()=>({count:async()=>0,evaluate:async()=>[]}),evaluate:async()=>20,
   async ariaSnapshotJSON(){
     await new Promise(resolve=>setTimeout(resolve,1200));
     return [{role:"heading",name:"First"},{role:"heading",name:"Second"}];
   }};
 const ui=adaptiveUi(page,{snapshotBudgetMs:8000,compactBudgetMs:1000});
 const result=await ui.observe({view:"compact"});
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.items.filter(item=>item.role==="heading").map(item=>item.name),["First","Second"]);
 assert.equal(result.data.truncated,false);
 assert.equal(result.data.reason,undefined);
});

test("a compact cursor expires with its observation after the fixed lifetime and a fresh observation pages again",async t=>{
 t.mock.method(Date,"now");
 const now=Date.now();
 const tree=Array.from({length:250},(_,i)=>({role:"heading",name:"H"+i}));
 const page={url:()=>adaptiveOrigin+"/home",locator:()=>({count:async()=>0,evaluate:async()=>[]}),
   evaluate:async()=>tree.length,ariaSnapshotJSON:async()=>tree};
 const ui=adaptiveUi(page,{compactBudgetMs:30000});
 const first=(await ui.observe({view:"compact"})).data;
 assert.equal(first.truncated,true);
 assert.ok(first.next_cursor);
 // Inside the lifetime the cursor still works; reading it must not extend the lifetime of the next one.
 Date.now.mock.mockImplementation(()=>now+299000);
 const second=(await ui.observe({view:"compact",cursor:first.next_cursor})).data;
 assert.equal(second.revision,first.revision);
 Date.now.mock.mockImplementation(()=>now+301000);
 assert.equal(second.next_cursor,null);
 // A cursor works once: the one already read stays stale however late it is shown again.
 assert.deepEqual(await ui.observe({view:"compact",cursor:first.next_cursor}),{status:"STALE_REFERENCE",data:{reason:"observation_changed"}});
 const expired=(await ui.observe({view:"compact"})).data;
 Date.now.mock.mockImplementation(()=>now+301000+310000);
 assert.deepEqual(await ui.observe({view:"compact",cursor:expired.next_cursor}),{status:"STALE_REFERENCE",data:{reason:"observation_changed"}});
 const fresh=(await ui.observe({view:"compact"})).data;
 assert.notEqual(fresh.revision,first.revision);
 const next=(await ui.observe({view:"compact",cursor:fresh.next_cursor})).data;
 assert.equal(next.revision,fresh.revision);
 assert.equal(next.items[0].name,"H"+fresh.items.length);
});

test("compact observation never returns a form control whose name and value could not be read before the budget ended",async()=>{
 // Reads of the first control succeed; later reads hang until their own timeout, as on a page that stops answering.
 let reads=0;
 const tree=Array.from({length:6},(_,i)=>({role:"textbox",ref:"e"+(i+1),name:"Field"+i}));
 const reading={name:"read",value:"v",text:"",safeName:true,label:""};
 const page={url:()=>adaptiveOrigin+"/home",evaluate:async()=>tree.length,ariaSnapshotJSON:async()=>tree,
   locator:selector=>selector.startsWith("aria-ref=")?{count:async()=>1,isVisible:async()=>true,
     async evaluate(fn,arg,options){
       if(++reads<=2)return reading;
       await new Promise(resolve=>setTimeout(resolve,options?.timeout??1000));
       throw Error("timeout");
     }}:{count:async()=>0,evaluate:async()=>[]}};
 const ui=adaptiveUi(page,{snapshotBudgetMs:8000,compactBudgetMs:1000});
 const result=await ui.observe({view:"compact"});
 assert.equal(result.status,"OK");
 assert.equal(result.data.truncated,true);
 assert.equal(result.data.reason,"snapshot_budget");
 assert.equal(result.data.next_cursor,null);
 const controls=result.data.items.filter(item=>item.role==="textbox");
 assert.ok(controls.length>=1);
 for(const item of controls){
   assert.ok(item.name&&item.name!=="",`control ${JSON.stringify(item)} was returned without a name`);
 }
});

test("interactive cursor preserves one revision and references until replaced or expired",async t=>{
 t.mock.method(Date,"now");
 const now=Date.now();
 const box={x:1,y:2,width:30,height:20};
 const tree=Array.from({length:250},(_,i)=>({role:"button",ref:"e"+(i+1),name:"B"+i,box}));
 const page={url:()=>adaptiveOrigin+"/home",evaluate:async()=>tree.length,ariaSnapshotJSON:async()=>tree,
   locator:selector=>selector.startsWith("aria-ref=")?{count:async()=>1,isVisible:async()=>true,
     elementHandle:async()=>({ownerFrame:async()=>page,dispose:async()=>{},
       evaluate:async fn=>fn({isConnected:true,closest:()=>null})})}:{count:async()=>0}};
 const ui=adaptiveUi(page);
 const first=(await ui.observe({view:"interactive"})).data;
 assert.equal(first.truncated,true);
 assert.ok(first.next_cursor);
 assert.ok(first.items.length<=160);
 assert.equal(first.counts.items,250);
 const items=[...first.items];
 let cursor=first.next_cursor;
 while(cursor){
   const next=(await ui.observe({view:"interactive",cursor})).data;
   assert.equal(next.revision,first.revision);
   assert.equal(next.truncated,next.next_cursor!==null);
   items.push(...next.items);
   cursor=next.next_cursor;
 }
 assert.deepEqual(items.map(item=>item.name),tree.map(item=>item.name));
 for(const item of [items.at(0),items.at(-1)]){
   const inspected=await ui.inspect_ref({revision:first.revision,ref:item.ref});
   assert.equal(inspected.status,"OK");
   assert.equal(inspected.data.name,item.name);
 }
 const stale={status:"STALE_REFERENCE",data:{reason:"observation_changed"}};
 assert.deepEqual(await ui.observe({view:"interactive",cursor:opaqueToken}),stale);
 const replaced=(await ui.observe({view:"interactive"})).data;
 await ui.observe({view:"compact"});
 assert.deepEqual(await ui.observe({view:"interactive",cursor:replaced.next_cursor}),stale);
 const expired=(await ui.observe({view:"interactive"})).data;
 Date.now.mock.mockImplementation(()=>now+310000);
 assert.deepEqual(await ui.observe({view:"interactive",cursor:expired.next_cursor}),stale);
});

test("adaptive content exposes capped pages and rejects mismatched, changed and expired revisions",async t=>{
 t.mock.method(Date,"now");
 const now=Date.now(),stale={status:"STALE_REFERENCE",data:{reason:"observation_changed"}};
 let text="x".repeat(20000)+"end";
 const page={url:()=>adaptiveOrigin+"/home",locator:selector=>selector==="body"?
   {evaluate:async()=>({text,links:[]})}:{count:async()=>0}};
 const ui=adaptiveUi(page);
 const first=(await ui.observe({view:"content",links:true})).data;
 assert.equal(first.text.length,20000);
 assert.equal(first.truncated,true);
 assert.equal(first.next_offset,20000);
 assert.equal(first.counts.characters,20003);
 const params={view:"content",revision:first.revision,offset:first.next_offset,links:false};
 const second=(await ui.observe(params)).data;
 assert.equal(second.text,"end");
 assert.equal(second.truncated,false);
 assert.equal(second.next_offset,null);
 assert.deepEqual(await ui.observe({...params,revision:opaqueToken}),stale);
 text+="!";
 assert.deepEqual(await ui.observe(params),stale);
 text=text.slice(0,-1);
 Date.now.mock.mockImplementation(()=>now+310000);
 assert.deepEqual(await ui.observe(params),stale);
});

test("adaptive content reports link truncation only when returning link addresses",async t=>{
 const links=Array.from({length:200},(_,i)=>({text:`Guide ${i}`,href:`${adaptiveOrigin}/guide/${i}`}));
 const text=links.map(link=>link.text).concat("Guide 200").join(" ");
 const page={url:()=>adaptiveOrigin+"/manual",locator:selector=>selector==="body"?
   {evaluate:async()=>({text,links,links_truncated:true})}:{count:async()=>0}};
 const ui=adaptiveUi(page);
 const on=await ui.observe({view:"content",links:true});
 const off=await ui.observe({view:"content",links:false});
 assert.equal(on.status,"OK");
 assert.equal(off.status,"OK");
 assert.equal(on.data.links.length,200);
 assert.equal(on.data.links_truncated,true);
 assert.equal(on.data.truncated,true);
 assert.equal(off.data.complete,true);
 assert.equal(off.data.truncated,false);
 assert.notEqual(on.data.revision,off.data.revision);
 const {links:_links,links_truncated:_linksTruncated,...onData}=on.data;
 assert.deepEqual(off.data,{...onData,revision:off.data.revision,truncated:false});
 t.diagnostic(JSON.stringify({links_on_bytes:Buffer.byteLength(JSON.stringify(on)),links_off_bytes:Buffer.byteLength(JSON.stringify(off))}));
});

test("adaptive row pages expose only extracted cells and reject foreign or expired cursors",async t=>{
 t.mock.method(Date,"now");
 const now=Date.now(),stale={status:"STALE_REFERENCE",data:{reason:"observation_changed"}};
 const page={url:()=>adaptiveOrigin+"/home",locator:()=>({count:async()=>0}),
   async evaluate(_extract,[,{index,start,count,resume}]){
     if(index===null)return {status:"OK",tables:2,sizes:[{rows:2,cells:2},{rows:2,cells:2}]};
     const rows=[{row_index:0,cells:["ordinary"]},{row_index:1,cells:["second"]}].slice(start,start+count);
     const next=(resume?.row??start)+rows.length;
     return {status:"OK",table_index:index,tables:2,rows,rendered_rows:2,total_rows:2,virtualized:false,...(next<2?{resume:{row:next,logical:next}}:{})};
   }};
 const ui=adaptiveUi(page);
 const first=await ui.observe({view:"rows",table:1,limit:1});
 assert.equal(first.status,"OK");
 assert.doesNotMatch(JSON.stringify(first),/main-canary-A/u);
 assert.deepEqual(first.data.rows,[{row_index:0,cells:["ordinary"]}]);
 assert.equal(first.data.truncated,true);
 assert.deepEqual(await ui.observe({view:"rows",row_cursor:first.data.row_cursor,table:0}),stale);
 const last=(await ui.observe({view:"rows",row_cursor:first.data.row_cursor})).data;
 assert.equal(last.table_index,1);
 assert.equal(last.rows[0].row_index,1);
 assert.equal(last.complete,true);
 assert.equal(last.row_cursor,null);
 const expiring=(await ui.observe({view:"rows",limit:1})).data;
 Date.now.mock.mockImplementation(()=>now+310000);
 assert.deepEqual(await ui.observe({view:"rows",row_cursor:expiring.row_cursor}),stale);
});

function resolutionFixture(){
 const box={x:1,y:2,width:80,height:24};
 const controls=[
   {ref:"e3",role:"button",name:"Main",tag:"button"},
   {ref:"f1e2",role:"link",name:"Frame link",tag:"a",href:adaptiveOrigin+"/target"}
 ];
 let nodes=499,snapshots=0;
 // Playwright hands back the same DOM node for every locator of one control, so a pinned handle from observe
 // still matches the element a later resolve finds. Keep one element per control to model that.
 const handles=new Map();
 const makeFrame=(refs,children=[])=>({
   childFrames:()=>children,
   locator(selector){
     if(selector==="iframe, frame")return {count:async()=>children.length};
     if(selector==="aria-ref=e1")return {elementHandle:async()=>({
       contentFrame:async()=>children.find(frame=>frame.locator("aria-ref=f1e2").elementHandle),dispose:async()=>{}
     })};
     const control=refs.find(entry=>selector==="aria-ref="+entry.ref);
     if(!control)return {count:async()=>0};
     const element=handles.get(control)??handles.set(control,{
       // A handle passed to its own page is the node itself.
       evaluate:async(fn,args)=>typeof args?.evaluate==="function"?args===handles.get(control):fn({
         localName:control.tag,href:control.href,isConnected:true,textContent:control.name,
         matches:()=>control.credential===true,closest:()=>null,getAttribute:()=>null,
         hasAttribute:()=>false,getRootNode:()=>({})
       },args),
       ownerFrame:async()=>this,boundingBox:async()=>box,isEnabled:async()=>true,isVisible:async()=>true,
       waitForElementState:async()=>{},dispose:async()=>{}
     }).get(control);
     return {
       count:async()=>control.matches??1,isVisible:async()=>true,elementHandle:async()=>element,
       elementHandles:async()=>Array(control.matches??1).fill(element),
       evaluate:async(fn,arg)=>typeof arg?.selector==="string"?element.evaluate(fn,arg):fn(element,arg),
       locator:()=>({count:async()=>1,getByRole:(role,{name,exact})=>({role,name,exact})}),
       and:({role,name,exact})=>({count:async()=>Number(exact&&role===control.role&&name===control.name),evaluate:async(fn,arg)=>fn(element,arg)})
     };
   }
 });
 const child=makeFrame([controls[1]]),children=[child],main=makeFrame([controls[0]],children);
 // Main-frame locators belong to Page, but their handles belong to Frame.
 let url=adaptiveOrigin+"/home";
 const page=Object.assign(new EventEmitter(),{
   url:()=>url,mainFrame:()=>main,frames:()=>[main,...children],
   locator:main.locator.bind(main),evaluate:async()=>nodes,
   async ariaSnapshotJSON(){
     snapshots++;
     const toNode=control=>({role:control.role,name:control.name,ref:control.ref,box,url:control.href});
     return [toNode(controls[0]),...(children.includes(child)?
       [{role:"iframe",ref:"e1",children:[toNode(controls[1])]}]:[])];
   }
 });
 return {page,controls,main,child,children,changeUrl:value=>{url=value;},
   resize:value=>{nodes=value;},snapshots:()=>snapshots};
}

test("resolveMode validates options and selects snapshot or fast at the live dense boundary",async()=>{
 for(const mode of ["auto","fast","snapshot"]){
   for(const dense of [false,true]){
     const {page,resize,snapshots}=resolutionFixture();
     const ui=adaptiveUi(page,{resolveMode:mode,denseNodeThreshold:500});
     const {data:{revision,items}}=await ui.observe({view:"interactive"});
     if(dense)resize(500);
     for(const item of [...items].reverse().concat(items)){
       const result=await ui.inspect_ref({revision,ref:item.ref});
       assert.equal(result.status,"OK",item.name);
       assert.equal(result.data.name,item.name);
       assert.deepEqual(result.data.frame,item.frame);
     }
     const actual=mode==="auto"?(dense?"fast":"snapshot"):mode;
     assert.equal(snapshots(),actual==="fast"?1:5);
     const diagnostics=browserDiagnosticsFor(page);
     assert.ok(Number.isInteger(diagnostics[0].snapshot_ms));
     assert.equal(diagnostics.slice(1).length,4);
     assert.ok(diagnostics.slice(1).every(event=>event.resolve_mode===actual&&
       Number.isInteger(event.resolve_ms)&&event.resolve_ms>=0));
     assert.doesNotMatch(JSON.stringify(diagnostics),/Frame link|\/target/u);
   }
 }
 for(const value of [null,"legacy",0,{},["fast"]])
   assert.throws(()=>adaptiveUi(resolutionFixture().page,{resolveMode:value}),/resolveMode/u);
});

test("fast resolve rejects a changed role, name, href, tag, credential, or non-unique reference",async()=>{
 for(const [property,value] of [
   ["role","button"],["name","Different link"],["href",adaptiveOrigin+"/different"],["tag","span"],
   ["credential",true],["matches",0],["matches",2]
 ]){
   const {page,controls,snapshots}=resolutionFixture();
   const ui=adaptiveUi(page,{resolveMode:"fast"});
   const {data:{revision,items}}=await ui.observe({view:"interactive"});
   controls[1][property]=value;
   assert.deepEqual(await ui.inspect_ref({revision,ref:items[1].ref}),{status:"STALE_REFERENCE",data:{reason:property==="matches"?"element_gone":"element_changed"}},property);
   assert.equal((await ui.inspect_ref({revision,ref:items[0].ref})).status,"OK");
   assert.equal(snapshots(),1);
 }
});

test("a resolved element is asked for its own facts again, and for the page's only when one of them changed",async()=>{
 const {page,controls,main}=resolutionFixture(),locate=main.locator.bind(main);
 let roleQueries=0;
 page.locator=selector=>{
   const locator=locate(selector);
   return locator.and?{...locator,and:query=>{roleQueries++;return locator.and(query);}}:locator;
 };
 const ui=adaptiveUi(page,{resolveMode:"fast"});
 const {data:{revision,items}}=await ui.observe({view:"interactive"});
 assert.equal((await ui.inspect_ref({revision,ref:items[0].ref})).status,"OK");
 assert.equal(roleQueries,1,"one role query serves all the checks of one call");
 controls[0].name="Other";
 assert.equal((await ui.inspect_ref({revision,ref:items[0].ref})).data.reason,"element_changed");
});

test("registered login detection uses only main navigation status or top credential dominance",async()=>{
 const page=new EventEmitter(),main={},child={};
 let fields=0,outside=0,unavailable=false;
 const box={x:1,y:1,width:20,height:20};
 Object.assign(page,{url:()=>adaptiveOrigin+"/home",mainFrame:()=>main,evaluate:async()=>10,
   ariaSnapshotJSON:async()=>[{role:"heading",name:"Settings"}],
   locator:()=>({count:async()=>{
     if(unavailable)throw Error("fixture-credential-canary");
     return fields;
   },evaluateAll:async(_fn,arg)=>typeof arg==="number"?[box]:outside})
 });
 const ui=adaptiveUi(page,{registeredSite:true});
 const probe=()=>ui.observe({view:"interactive"});
 const response=(status,frame=main,nav=true,type="document")=>page.emit("response",{
   status:()=>status,request:()=>({isNavigationRequest:()=>nav,resourceType:()=>type,frame:()=>frame})
 });
 const auth={status:"AUTH_REQUIRED",native_sign_in:true};
 assert.equal((await probe()).status,"OK");
 for(const ignored of [[401,child],[401,main,false],[401,main,true,"fetch"]]){
   response(...ignored);
   assert.equal((await probe()).status,"OK");
 }
 response(401);
 assert.deepEqual(await probe(),auth);
 response(200);
 fields=1;
 outside=3;
 assert.deepEqual(await probe(),auth);
 outside=4;
 assert.equal((await probe()).status,"OK","mixed page remains observable");
 assert.deepEqual(browserDiagnosticsFor(page).at(-1),{login_dominance:{credential_fields:1,outside_controls:4}});
 for(const [key,count,expected] of [[0,0,"AUTH_REQUIRED"],[0,1,"OK"],[50,50,"AUTH_REQUIRED"],[50,51,"OK"]]){
   outside=count;
   assert.equal((await adaptiveUi(page,{registeredSite:true,loginDominanceK:key}).observe({view:"compact"})).status,expected);
 }
 for(const value of [-1,51,0.5,"3",null])
   assert.throws(()=>adaptiveUi(page,{loginDominanceK:value}),/loginDominanceK/u);
 unavailable=true;
 response(401);
 assert.deepEqual(await probe(),{status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});
 assert.doesNotMatch(JSON.stringify(browserDiagnosticsFor(page)),/fixture-credential-canary/u);
});

test("auto resolves without a snapshot when observed cost projects over the budget",async t=>{
 const {page,resize,snapshots}=resolutionFixture();
 const snapshot=page.ariaSnapshotJSON;
 let time=0;
 t.mock.method(performance,"now",()=>time);
 page.ariaSnapshotJSON=async()=>{
   time+=900;
   return snapshot();
 };
 const ui=adaptiveUi(page,{snapshotBudgetMs:1000,denseNodeThreshold:2000});
 const {data:{revision,items}}=await ui.observe({view:"interactive"});
 resize(600);
 const ref={revision,ref:items[0].ref};
 assert.equal((await ui.inspect_ref(ref)).status,"OK");
 assert.equal(snapshots(),1);
 assert.equal(browserDiagnosticsFor(page).at(-1).resolve_mode,"fast");
 for(let attempt=0;attempt<129;attempt++)
   assert.equal((await ui.inspect_ref(ref)).status,"OK");
 const diagnostics=browserDiagnosticsFor(page);
 assert.equal(diagnostics.length,128);
 diagnostics[0].resolve_mode="modified";
 assert.equal(browserDiagnosticsFor(page)[0].resolve_mode,"fast");
});

test("original download destinations use the exact site approval and only images allow queries",()=>{
 const origin="https://fixture.test";
 const target=(url,kind="image",document=origin)=>originalDownloadTarget(url,kind,origin,document);
 assert.deepEqual(target(origin+"/image.png?v=version"),{url:origin+"/image.png?v=version",kind:"image"});
 assert.deepEqual(target(origin+"/file.pdf","link"),{url:origin+"/file.pdf",kind:"link"});
 for(const url of [origin+"/image.png#part",origin+"/image.png#","https://user:secret@fixture.test/image.png"])
   assert.deepEqual(target(url),{status:"FILE_TRANSFER_UNAVAILABLE"});
 assert.deepEqual(target(origin+"/file.pdf?version","link"),{status:"FILE_TRANSFER_UNAVAILABLE"});
 assert.deepEqual(target(origin+"/file.pdf","link","https://sibling.fixture.test"),{status:"FILE_TRANSFER_UNAVAILABLE"});
 for(const url of ["https://cdn.fixture.test/image.png","https://other.test/image.png"])
   assert.deepEqual(target(url),{status:"FILE_TRANSFER_UNAVAILABLE",data:{reason:"origin_not_approved"}});
 for(const [url,source_kind] of [["data:image/png;base64,AAAA","data"],["blob:"+origin+"/secret","blob"]])
   assert.deepEqual(target(url),{status:"FILE_TRANSFER_UNAVAILABLE",data:{source_kind}});
});

test("type and chords validate before dispatch, refuse credential targets and never replay",async()=>{
 const origin="https://fixture.invalid",page=new EventEmitter(),frame={};
 const box={x:1,y:1,width:100,height:24},held=new Set(),typed=[];
 let credential=false,failPress=true,dropInput=true,protectOnInput=false;
 const node={isConnected:true,closest:()=>credential?node:null,
   getRootNode:()=>({activeElement:node}),ownerDocument:{hasFocus:()=>true},value:"prefix"};
 const element={
   ownerFrame:async()=>frame,dispose:async()=>{},isEnabled:async()=>true,isEditable:async()=>true,focus:async()=>{},
   evaluate:async(fn,arg)=>Object.hasOwn(arg??{},"replaceSelection")?node.value:fn(node,arg)
 };
 const locator={count:async()=>1,isVisible:async()=>true,elementHandle:async()=>element,evaluate:async()=>null};
 Object.assign(page,{
   url:()=>origin+"/",mainFrame:()=>frame,evaluate:async()=>({origin:1,count:0,idle:1000,loading:false}),
   ariaSnapshotJSON:async()=>[{role:"textbox",name:"Fixture input",ref:"e1",box}],
   locator:selector=>selector==="aria-ref=e1"?locator:{count:async()=>0},
   keyboard:{
     down:async modifier=>held.add(modifier),
     up:async modifier=>held.delete(modifier),
     press:async()=>{
       assert.deepEqual([...held],["Control","Shift"]);
       if(failPress)throw Error("fixture key failure");
     },
     type:async(character,options)=>{
       assert.equal(held.size,0);
       assert.equal(options.delay,0);
       typed.push(character);
       if(!dropInput)node.value+=character;
       if(protectOnInput)credential=true;
     }
   }
 });
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate()});
 const observed=await ui.observe({view:"interactive"});
 const target={revision:observed.data.revision,ref:observed.data.items[0].ref};
 const type={...target,kind:"type",text:"!"};
 const chord={...target,kind:"press",key:"Enter",modifiers:["Control","Shift"]};
 for(const input of [
   {...type,text:""},{...type,text:"x".repeat(10001)},
   {...chord,key:"F1"},{...chord,key:"a",modifiers:[]},{...chord,modifiers:["Control","Control"]},
   {...chord,modifiers:["Control","Shift","Alt","Meta"]},{...chord,modifiers:["Super"]}
 ]){
   const refused=input.text?.length===10001?{status:"INVALID_INPUT",data:{characters:10001,most:10000,delivered:0,effect:"none"}}:{status:"INVALID_INPUT"};
   assert.deepEqual(await ui.act_ref(input),refused);
   assert.deepEqual(await ui.batch({steps:[{op:"act_ref",args:input}]}),refused);
 }
 credential=true;
 node.value="credential-canary";
 for(const input of [{...type,kind:"fill"},type,chord])
   assert.deepEqual(await ui.act_ref(input),{status:"STALE_REFERENCE",data:{reason:"element_changed"}});
 assert.deepEqual(typed,[]);
 assert.deepEqual([...held],[]);
 credential=false;
 node.value="prefix";
 assert.equal((await ui.act_ref(chord)).status,"OUTCOME_UNVERIFIED");
 assert.deepEqual([...held],[]);
 const unverified=await ui.act_ref(type);
 assert.equal(unverified.status,"OUTCOME_UNVERIFIED");
 assert.equal(unverified.data.outcome_facts.value_confirmed,false);
 assert.deepEqual(typed,["!"]);
 dropInput=false;
 failPress=false;
 const batch=await ui.batch({steps:[{op:"act_ref",args:chord},{op:"act_ref",args:type}]});
 assert.deepEqual([batch.status,batch.data.stop_reason],["PARTIAL","OUTCOME_UNVERIFIED"]);
 assert.equal(node.value,"prefix!");
 assert.deepEqual([...held],[]);
 protectOnInput=true;
 const interrupted=await ui.act_ref({...type,text:"ab"});
 assert.equal(interrupted.status,"PARTIAL");
 assert.equal(interrupted.data.delivered,1);
 assert.equal(interrupted.data.outcome_facts.value_confirmed,"unknown");
 assert.deepEqual(typed,["!","!","a"]);
});

test("complex ref actions refuse stale or protected endpoints and do not replay uncertain input",async()=>{
 const origin="https://fixture.invalid",page=new EventEmitter(),frame={};
 const boxes=[{x:10,y:10,width:40,height:20},{x:150,y:10,width:40,height:20},{x:10,y:60,width:40,height:20}];
 let protectedIndex=-1,pressed=false,failMove=false,failDown=false,dragStarted=false,changed=false,dropped=false;
 let moves=[],downs=0,ups=0,fallbacks=0,keys=0,frameBeforeDrop=false;
 const slider={native:false,min:0,max:10,now:2};
 const locators=boxes.map((box,i)=>{
   const node={isConnected:true,closest:()=>i===protectedIndex?node:null,
     getRootNode:()=>({activeElement:node}),ownerDocument:{hasFocus:()=>true}};
   const element={
     ownerFrame:async()=>frame,dispose:async()=>{},isEnabled:async()=>true,focus:async()=>{},
     scrollIntoViewIfNeeded:async()=>{},boundingBox:async()=>box,
     evaluate:async(fn,arg)=>fn.toString().includes("valueAsNumber")?{...slider}:
       fn.toString().includes("elementFromPoint")?true:fn(node,arg),
     evaluateHandle:async()=>({
       evaluate:async fn=>fn({read:()=>({started:dragStarted,dropped,targetDropped:dropped,changed,draggable:true}),stop(){}}),
       dispose:async()=>{}
     })
   };
   return {count:async()=>1,isVisible:async()=>true,elementHandle:async()=>element,evaluate:async()=>null,
     dragTo:async()=>{fallbacks++;dropped=true;}};
 });
 Object.assign(page,{
   url:()=>origin+"/",mainFrame:()=>frame,
   evaluate:async code=>{
    if(code.name==="nextFrame")frameBeforeDrop=pressed&&moves.at(-1).x===170;
    const frames=typeof code==="string"&&code.includes("requestAnimationFrame");
    if(frames)await new Promise(resolve=>setImmediate(resolve));
    return {origin:1,count:Number(changed),idle:1000,loading:false,
     ...(frames?{surface:{document:true,stable:true}}:{})};
   },
   ariaSnapshotJSON:async()=>boxes.map((box,i)=>({role:i===2?"slider":"button",
     name:"Control "+i,ref:"e"+(i+1),box})),
   locator:selector=>locators[Number(selector.slice("aria-ref=e".length))-1]??{count:async()=>0},
   mouse:{
     move:async(x,y)=>{
       moves.push({x,y,pressed});
       if(pressed&&failMove)throw Error("fixture move failure");
     },
     down:async()=>{downs++;pressed=true;if(failDown)throw Error("fixture down failure");},
     up:async()=>{ups++;pressed=false;}
   },
   keyboard:{press:async()=>{keys++;}}
 });
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
   {effectGate:createEffectGate()});
 const observed=await ui.observe({view:"interactive"});
 const newer=await ui.observe({view:"interactive"});
 const refs=data=>data.items.map(item=>item.ref);
 const [source,target,range]=refs(newer.data),revision=newer.data.revision;
 const drag={kind:"drag",revision,ref:source,target_ref:target};
 for(const input of [{...drag,revision:observed.data.revision},{...drag,target_ref:refs(observed.data)[1]},
   {...drag,ref:refs(observed.data)[0]}])
   assert.equal((await ui.act_ref(input)).status,"STALE_REFERENCE");
 for(const index of [0,1]){
   protectedIndex=index;
   assert.equal((await ui.act_ref(drag)).status,"STALE_REFERENCE");
 }
 for(const kind of ["dblclick","contextclick","slide"]){
   protectedIndex=2;
   assert.equal((await ui.act_ref({kind,revision,ref:range,...(kind==="slide"?{value:3}:{})})).status,"STALE_REFERENCE");
 }
 assert.equal(downs,0);
 assert.equal(keys,0);
 protectedIndex=-1;
 const slide={kind:"slide",revision,ref:range,value:8};
 for(const value of [NaN,Infinity,-Infinity,11])
   assert.equal((await ui.act_ref({...slide,value})).status,"INVALID_INPUT");
 const unverified=await ui.batch({steps:[{op:"act_ref",args:slide},{op:"act_ref",args:drag}]});
 assert.equal(unverified.data.results[0].status,"OUTCOME_UNVERIFIED");
 assert.equal(unverified.data.results[0].data.outcome_facts.value_confirmed,false);
 assert.equal(keys,1);
 assert.equal(downs,0);

 dragStarted=true;
 for(const failure of ["down","move"]){
   failDown=failure==="down";
   failMove=failure==="move";
   assert.equal((await ui.act_ref(drag)).status,"OUTCOME_UNVERIFIED");
   assert.equal(pressed,false);
   assert.equal(ups,downs);
   assert.equal(fallbacks,0);
 }
 failMove=false;
 moves=[];
 dragStarted=false;
 const noChange=await ui.act_ref(drag);
 assert.equal(noChange.status,"OUTCOME_UNVERIFIED");
 assert.equal(noChange.data.outcome_facts.dispatched,true);
 const heldMoves=moves.filter(move=>move.pressed);
 assert.ok(heldMoves.length>=7);
 assert.deepEqual(heldMoves.at(-1),{x:170,y:20,pressed:true});
 assert.equal(frameBeforeDrop,true,"the target gets a frame before the final dragover and release");
 assert.equal(fallbacks,0);
 dragStarted=true;
 changed=true;
 assert.equal((await ui.act_ref(drag)).status,"OK");
 assert.equal(fallbacks,0);
 changed=false;
 assert.equal((await ui.act_ref(drag)).data.outcome_facts.drop_observed,true);
 assert.equal(fallbacks,1);
 assert.equal(pressed,false);
});

test("universal interactive pages deliver all 400 controls through noninteractive wrappers within final byte budget",async()=>{
 const tree=Array.from({length:400},(_,i)=>({role:"group",children:[{
   role:"button",name:"Control "+i,ref:"e"+(i+1),box:{x:1,y:i,width:20,height:20}
 }]}));
 for(const busy of [false,true]){
   const images=[{kind:"modal",alt:"증거".repeat(90),title:"画像".repeat(90),width:1280,height:720}];
   const page={url:()=>adaptiveOrigin+"/home",locator:selector=>({count:async()=>busy&&selector==='[aria-busy="true"]:visible'?1:0}),
     evaluate:async fn=>fn.name==="enlargedImages"?images:805,ariaSnapshotJSON:async()=>tree};
   const ui=adaptiveUi(page,{resolveMode:"snapshot"});
   const names=[];
   let cursor,revision;
   do{
     const result=await ui.observe({view:"interactive",...(cursor?{cursor}:{})});
     assert.equal(result.status,"OK");
     const data=result.data;
     revision??=data.revision;
     assert.equal(data.revision,revision);
     assert.ok(data.items.length>0&&data.items.length<=160);
     assert.ok(Buffer.byteLength(JSON.stringify(data))<=16384);
     assert.equal(data.render.state,busy?"LOADING":"READY");
     assert.ok(Array.isArray(data.render.basis));
     if(busy)assert.ok(data.render.signals.includes("busy_region"));
     assert.equal(data.truncated,Boolean(data.next_cursor));
     if(!cursor)assert.equal(data.images.length,1);
     names.push(...data.items.filter(item=>item.role==="button").map(item=>item.name));
     cursor=data.next_cursor;
   }while(cursor);
   assert.deepEqual(names,tree.map(node=>node.children[0].name));
 }
});

// The one question that is asked first of a document: whether it has a credential field or a frame at all.
const anyOf=selector=>selector.startsWith("reach_any_of=");
test("late frames are rescanned and an unreadable frame is left out instead of refusing the page",async()=>{
 for(const count of [0,1,null]){
   let children=[];
   const frame={
     childFrames:()=>[],
     locator:selector=>({count:async()=>{
       if(anyOf(selector))return 1;
       if(selector!==credentialFields)return 0;
       if(count===null)throw Error("Frame unavailable");
       return count;
     }})
   };
   const main={childFrames:()=>children};
   const page={
     mainFrame:()=>main,
     frames:()=>[main,...children],
     locator:selector=>({count:async()=>{
       if(selector===credentialFields)return 0;
       // "There may be something": what there is, is then asked for with the two questions below.
       if(anyOf(selector))return 1;
       children=[frame];
       return 1;
     }})
   };
   const result=await protectedBrowserView(page);
   if(count===null){
     assert.equal(result.denial,undefined);
     assert.equal(result.entries.length,1,"only the proven main document is read");
     assert.equal(result.omitted,1);
     assert.equal(result.count,0);
   }else{
     assert.equal(result.denial,undefined);
     assert.equal(result.count,count);
     assert.equal(result.entries.length,2);
   }
 }
});

test("universal frame events stale only dependent refs, while main navigation stales all refs",async()=>{
 for(const mode of ["fast","snapshot"]){
   const {page,main,child,children,changeUrl}=resolutionFixture();
   const ui=adaptiveUi(page,{resolveMode:mode});
   const observe=async()=>{
     const result=await ui.observe({view:"interactive"});
     assert.equal(result.status,"OK");
     const {revision,items}=result.data;
     return items.map(({ref})=>({revision,ref}));
   };
   const [mainRef,childRef]=await observe();
   const inspect=async(ref,status)=>assert.equal((await ui.inspect_ref(ref)).status,status);
   const ad={childFrames:()=>[],locator:()=>({count:async()=>0})};
   children.unshift(ad);
   page.emit("frameattached",ad);
   await inspect(mainRef,"OK");
   assert.equal((await ui.act_ref({...mainRef,kind:"wait"})).status,"OK");
   await inspect(childRef,"OK");
   page.emit("framenavigated",ad);
   await inspect(mainRef,"OK");
   children.shift();
   page.emit("framedetached",ad);
   await inspect(mainRef,"OK");

   page.emit("framenavigated",child);
   await inspect(childRef,"STALE_REFERENCE");
   await inspect(mainRef,"OK");
   const [,newChildRef]=await observe();
   children.pop();
   page.emit("framedetached",child);
   await inspect(newChildRef,"STALE_REFERENCE");
   const [beforeHistory]=await observe();
   changeUrl(adaptiveOrigin+"/home#history");
   page.emit("framenavigated",main);
   await inspect(beforeHistory,"STALE_REFERENCE");
   const [beforeReload]=await observe();
   page.emit("framenavigated",main);
   await inspect(beforeReload,"STALE_REFERENCE");
 }
});

function scanFixture(onOwners){
 const page=new EventEmitter(),children=[];
 const main={childFrames:()=>children};
 const frame=(count=0)=>({
   scans:0,childFrames:()=>[],
   locator(selector){return {count:async()=>{
     if(anyOf(selector))return 1;
     if(selector!==credentialFields)return 0;
     this.scans++;
     return typeof count==="function"?count():count;
   }};}
 });
 Object.assign(page,{mainFrame:()=>main,frames:()=>[main,...children],locator:selector=>({
   count:async()=>{
     if(selector===credentialFields)return 0;
     if(anyOf(selector))return 1;
     onOwners?.();
     return children.length;
   }
 })});
 return {page,main,children,frame};
}

test("frame scan retries additions and reuses stable frame proofs",async()=>{
 let additions=0;
 const {page,children,frame}=scanFixture(()=>{
   if(additions++<5)children.push(frame(1));
 });
 children.push(frame());
 const result=await protectedBrowserView(page);
 assert.equal(result.denial,undefined);
 assert.equal(result.count,5);
 assert.equal(result.entries.length,7);
 assert.deepEqual(result.entries.slice(1).map(entry=>entry.frame),children);
 assert.ok(children.every(child=>child.scans===1));
});

test("frame scan rejects a credential frame attached after the topology snapshot",async()=>{
 const {page,main,children,frame}=scanFixture();
 const late=frame(1);
 let reads=0;
 // Read 1 is the scan topology, read 2 the post-count snapshot, read 3 the final proof.
 main.childFrames=()=>{
   if(++reads===3)children.push(late);
   return children;
 };
 const result=await protectedBrowserView(page);
 assert.equal(result.denial,undefined);
 assert.equal(result.count,1);
 assert.ok(result.entries.some(entry=>entry.frame===late));
});

test("persistent churn and a stalled frame count leave those frames out and never refuse the page",{timeout:20000},async()=>{
 const {page,children,frame}=scanFixture(()=>children.push(frame()));
 const churn=await protectedBrowserView(page);
 assert.equal(churn.denial,undefined);
 assert.equal(churn.entries[0].path.length,0,"the main document stays proven");
 assert.ok(churn.omitted>0);
 const stalled=scanFixture();
 stalled.children.push(frame(()=>new Promise(()=>{})));
 const started=performance.now();
 const result=await protectedBrowserView(stalled.page);
 assert.equal(result.denial,undefined);
 assert.equal(result.entries.length,1);
 assert.equal(result.omitted,1);
 assert.ok(performance.now()-started<6000,"a stalled frame does not hold the page for the whole scan deadline");
});

test("frame scan drops a detached frame and invalidates a navigated frame proof",async()=>{
 let round=0;
 const {page,children,frame}=scanFixture(()=>{
   if(++round===2)page.emit("framenavigated",navigating);
 });
 const navigating=frame(()=>round<2?0:1);
 const detaching=frame(()=>{
   children.pop();
   page.emit("framedetached",detaching);
   throw Error("Frame detached");
 });
 children.push(navigating,detaching);
 const result=await protectedBrowserView(page);
 assert.equal(result.denial,undefined);
 assert.equal(result.count,1);
 assert.equal(navigating.scans,2);
 assert.ok(!result.entries.some(entry=>entry.frame===detaching));
});

test("interactive bracket keeps main controls when a late frame is unreadable, navigated, detached or holds credentials",async()=>{
 for(const mode of ["empty","credential","unreadable","navigated","detached"]){
   const {page,children,frame}=scanFixture();
   const late=frame(()=>{
     if(mode==="unreadable")throw Error("Frame unreadable");
     return Number(mode==="credential"||mode==="navigated");
   });
   const existing=frame(()=>Number(existing.changed));
   existing.changed=false;
   if(mode==="navigated"||mode==="detached")children.push(existing);
   Object.assign(page,{url:()=>adaptiveOrigin+"/home",evaluate:async()=>3,
     ariaSnapshotJSON:async()=>{
       if(mode==="navigated"){
         existing.changed=true;
         page.emit("framenavigated",existing);
       }else if(mode==="detached"){
         children.pop();
         page.emit("framedetached",existing);
       }else{
         children.push(late);
         page.emit("frameattached",late);
       }
       return [{role:"button",name:"Main",ref:"e1",box:{x:1,y:2,width:80,height:24}}];
     }});
   const result=await adaptiveUi(page,{resolveMode:"snapshot"}).observe({view:"interactive"});
   assert.equal(result.status,"OK",mode+" "+JSON.stringify(result));
   assert.equal(result.data.items.find(item=>item.name==="Main")?.name,"Main");
   assert.ok(result.data.items.find(item=>item.name==="Main").ref);
 }
});

test("interactive projection drops items from a frame lost before the closing scan",async()=>{
 const {page,child,children}=resolutionFixture();
 const locator=page.locator;
 let ownerChecks=0;
 page.locator=selector=>{
   const original=locator(selector);
   if(selector!=="iframe, frame")return original;
   return {count:async()=>{
     if(++ownerChecks===2){
       children.pop();
       page.emit("framedetached",child);
     }
     return original.count();
   }};
 };
 const result=await adaptiveUi(page,{resolveMode:"snapshot"}).observe({view:"interactive"});
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.items.map(({name})=>name),["Main"]);
 assert.equal(result.data.truncated,true);
});

test("public navigation failures with a response report the sanitized final URL",async()=>{
 const origin="https://fixture.invalid";
 let current=origin+"/start",status=418,responsePath="/landed";
 const page={url:()=>current,locator:()=>({count:async()=>0}),goto:async()=>{
   if(status===null)throw Error("net::ERR_CONNECTION_RESET");
   current=origin+"/landed?code=fixture-canary#fragment";
   return {status:()=>status,ok:()=>status===200,url:()=>origin+responsePath+"?code=fixture-canary"};
 }};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {publicContext:true,effectGate:createEffectGate()});
 const input={surface:"page",url:origin+"/start"};
 for(const [httpStatus,expected] of [[418,"UPSTREAM_ERROR"],[502,"UPSTREAM_ERROR"],[403,"FORBIDDEN"],[401,"AUTH_REQUIRED"],[200,"SURFACE_NOT_OBSERVED"]]){
  status=httpStatus;
  if(status===200)responsePath="/elsewhere";
  const result=await ui.navigate(input);
  assert.equal(result.status,expected);
  assert.deepEqual(result.data,{http_status:httpStatus,url_after:origin+"/landed",url_redacted:true,...(httpStatus===200?{progress:{command:"sent",address:"unknown",document:"unknown",screen:"unknown",data:"unknown",next:elsewhere}}:{})});
 }
 status=null;
 assert.deepEqual(await ui.navigate(input),{status:"UPSTREAM_ERROR"});
});

test("universal navigation reports failures observed during its own operation and settle wait",async()=>{
 const origin="https://fixture.invalid";
 const older={source:"upstream",status:404,category:"read"};
 const during={source:"upstream",status:403,category:"read"};
 const settling={source:"upstream",status:502,category:"read"};
 const failures=[older];
 let current=origin+"/home";
 const page={url:()=>current,goto:async destination=>{
   current=destination;
   if(destination.endsWith("/first")){
     failures.push(during);
     setTimeout(()=>failures.push(settling),25);
   }
   return {ok:()=>true,status:()=>200};
 }};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate(),requestFailures:()=>failures.splice(0)});
 const first=await ui.navigate({surface:"page",path:"/first"});
 assert.deepEqual(first.data.request_failures,[during,settling]);
 assert.equal(first.data.diagnostic_scope,"this_request");

 failures.push(older);
 const later=await ui.navigate({surface:"page",path:"/unrelated"});
 assert.deepEqual(later,{status:"OK",data:{surface:"page"}});
});

test("universal readiness reports delayed failures from after the previous operation, once",async()=>{
 const {page}=pointFixture(),origin="https://fixture.invalid";
 const absent={count:async()=>0,evaluateAll:async()=>[]};
 const delayed={source:"upstream",status:418,category:"read"};
 const failures=[delayed];
 page.getByRole=()=>({filter:()=>({...absent,and:()=>absent})});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate(),requestFailures:()=>failures.splice(0)});
 const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Results"}],wait_ms:0};
 const first=await ui.ready(input);
 assert.deepEqual(first.data.request_failures,[delayed]);
 assert.equal(first.data.diagnostic_scope,"since_previous_operation");
 assert.equal((await ui.ready(input)).data.request_failures,undefined);
});

test("D6 capture records the sanitized source url and a clean bounded title from the screenshot's page",async()=>{
 const origin="https://fixture.invalid",png=Buffer.from("fixture PNG");
 let address=origin+"/report?id=7#top",heading="  Quarterly\n\u0000 report\t ";
 const stored=[],main={childFrames:()=>[]};
 const locator={count:async()=>0,boundingBox:async()=>({width:30,height:30}),screenshot:async()=>png};
 const page={url:()=>address,title:async()=>{if(heading instanceof Error)throw heading;return heading;},
   viewportSize:()=>({width:640,height:480}),evaluate:async()=>({x:0,y:0}),getByRole:()=>locator,
   locator:()=>locator,mainFrame:()=>main,frames:()=>[main],on(){},off(){},screenshot:async()=>png};
 // store(png,surface,expected,render,tile,source,browserSettings): the source is the sixth argument.
 const artifacts={store:(...args)=>{stored.push(args[5]);return {status:"OK",data:{id:"opaque"}};}};
 const options={captureAllowed:()=>true,artifacts,effectGate:createEffectGate()};
 const registered=createBrowserNavigation(page,origin,async()=>({authenticated:true}),options);
 assert.equal((await registered.capture({kind:"viewport"})).status,"OK");
 assert.deepEqual(stored.at(-1),{url:origin+"/report?id=7#top",title:"Quarterly report"});
 heading="x".repeat(500);
 await registered.capture({kind:"viewport"});
 assert.equal(stored.at(-1).title.length,200);
 for(const failing of ["   ",new Error("title unavailable")]){
   heading=failing;
   assert.equal((await registered.capture({kind:"viewport"})).status,"OK");
   assert.equal(stored.at(-1).title,null);
 }
 const publicUi=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{...options,publicContext:true,siteMatcher:publicSiteMatcher});
 heading="Public page";
 address="https://fixture.invalid/report?token=canary#frag";
 const shot=await publicUi.capture({kind:"viewport"});
 assert.equal(shot.status,"OK",JSON.stringify(shot));
 assert.deepEqual(stored.at(-1),{url:origin+"/report",url_redacted:true,title:"Public page"});
 assert.equal(JSON.stringify(stored).includes("canary"),false);
});

test("generic navigation reports a committed redirect or query normalisation instead of a failure",async()=>{
 const origin="https://fixture.invalid";
 let current=origin+"/home",landing=null;
 const page={url:()=>current,goto:async address=>{current=landing??address;return {ok:()=>true,status:()=>200};}};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate()});
 // Same document with the query parameters in another order: no redirect to report.
 landing=origin+"/cases?b=2&a=1";
 const reordered=await ui.navigate({surface:"page",path:"/cases?a=1&b=2"});
 assert.equal(reordered.status,"OK");
 assert.equal(reordered.data.redirected,undefined);
 // The application adds its own default filter to the address it was given.
 landing=origin+"/cases?filter=default";
 const added=await ui.navigate({surface:"page",path:"/cases"});
 assert.equal(added.status,"OK");
 assert.equal(added.data.surface,"page");
 assert.equal(added.data.redirected,true);
 assert.equal(added.data.url_after,origin+"/cases?filter=default");
 // A route redirect inside the site is also a committed document.
 landing=origin+"/landing";
 const moved=await ui.navigate({surface:"page",path:"/"});
 assert.deepEqual([moved.status,moved.data.redirected,moved.data.url_after],["OK",true,origin+"/landing"]);
 // Leaving the site is still refused and reports where the page is.
 landing="https://other.invalid/refused";
 const foreign=await ui.navigate({surface:"page",path:"/cases"});
 assert.equal(foreign.status,"SURFACE_NOT_OBSERVED");
 assert.equal(foreign.data.url_after,"https://other.invalid/refused");
 // An address with a path that the client did not ask for is not silently the requested page in ready().
 landing=origin+"/landing";
 await ui.navigate({surface:"page",path:"/"});
 assert.deepEqual(await ui.ready({target:{surface:"page",path:"/"},witnesses:[{role:"heading",name:"Results"}],wait_ms:0}),{status:"SURFACE_NOT_OBSERVED",data:{reason:"target_mismatch",progress:{screen:"unknown",data:"unknown",next:elsewhere}}});
});

test("compact projection keeps non-geometric text next to a pointer control",async()=>{
 const {page,ui}=pointFixture();
 const box={x:4,y:15,width:90,height:20};
 page.ariaSnapshotJSON=async()=>[
   {role:"heading",name:"Navigation"},
   {role:"generic",cursor:"pointer",ref:"e1",box}
 ];
 const locate=page.locator;
 page.locator=selector=>({...locate(selector),evaluate:async(_fn,arg)=>arg.detail?{detail:{text:"Expand"},identity:null}:null});
 const result=await ui.observe({view:"compact"});
 assert.equal(result.status,"OK",JSON.stringify(result));
 assert.ok(result.data.items.some(item=>item.name==="Navigation"));
 assert.ok(result.data.items.some(item=>item.clickable&&item.text==="Expand"));
});

test("a projection exception records a fixed observation diagnostic",async()=>{
 const {page,ui}=pointFixture();
 page.ariaSnapshotJSON=async()=>{throw Error("private renderer contents");};
 const result=await ui.observe({view:"compact"});
 assert.deepEqual(result,{status:"OBSERVATION_FAILED",data:{reason:"projection_failed"}});
 assert.equal(browserDiagnosticsFor(page).at(-1).reason,"projection_failed");
});

test("a target observation gives a point-basis diagnosis without dispatch",async()=>{
 const {page,ui,calls}=pointFixture();
 const handle={evaluate:async()=>({tag:"BUTTON",documentId:1}),
   boundingBox:async()=>({x:10,y:20,width:40,height:25}),isEnabled:async()=>true,dispose:async()=>{}};
 // The lookup composes role locators (name, icon and unnamed candidates) and reads each candidate's ARIA node.
 const locator={count:async()=>1,elementHandle:async()=>handle,
   ariaSnapshotJSON:async()=>[{role:"button",name:"Continue"}],evaluate:async()=>true};
 for(const compose of ["filter","and","or","nth"])locator[compose]=()=>locator;
 page.mainFrame().getByRole=()=>locator;
 page.mainFrame().locator=()=>locator;
 const target=await ui.observe({view:"target",target:{role:"button",name:"Continue"}});
 assert.equal(target.status,"OK",JSON.stringify(target));
 const point=await ui.act_point({revision:target.data.revision,kind:"click",x:20,y:30});
 assert.equal(point.status,"STALE_REFERENCE");
 assert.equal(point.data.reason,"viewport_observation_required");
 assert.match(point.data.hint,/compact or interactive/u);
 assert.deepEqual(calls,[]);
});

test("C22 readiness path targets ignore an unspecified query, but require a supplied query",async()=>{
 const origin="https://fixture.invalid",found={count:async()=>1,evaluateAll:async()=>true};
 const page={url:()=>origin+"/find?filter=active",
  getByRole:()=>({filter:()=>({...found,and:()=>found})}),
  locator:()=>({count:async()=>0,evaluateAll:async()=>[]})};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 const input={target:{surface:"page",path:"/find"},witnesses:[{role:"heading",name:"Results"}],wait_ms:0};
 assert.equal((await ui.ready(input)).data.state,"READY");
 assert.equal((await ui.ready({...input,target:{surface:"page",path:"/find?filter=other"}})).data.reason,"target_mismatch");
});


test("C22 target name normalization removes icon tokens without fuzzy matching",async()=>{
 const {normalizeTargetName}=await import("./playwright_semantics.mjs");
 assert.equal(normalizeTargetName("  \uE000 Status   settings expand_more ",["expand_more"]),"Status settings");
 assert.equal(normalizeTargetName("Status settings expanded",["expand"]),"Status settings expanded");
 assert.equal(normalizeTargetName("F\u{F0000}ilter"),"Filter");
});

test("C22 navigation outcomes distinguish a verified route, pending work and missing evidence",async()=>{
 const {navigationOutcome}=await import("./outcome_tracker.mjs");
 assert.equal(navigationOutcome({matched:true,pending:true}),"destination_reached");
 assert.equal(navigationOutcome({matched:true,ready:true}),"content_ready");
 assert.equal(navigationOutcome({changed:true}),"wrong_destination");
 assert.equal(navigationOutcome({pending:true,dispatched:true}),"in_progress");
 assert.equal(navigationOutcome({dispatched:true}),"outcome_unverified");
 assert.equal(navigationOutcome({failed:true,matched:true}),"failed");
});

test("C22 rows align split cells with their headers using generic geometry",async()=>{
 const {runInNewContext}=await import("node:vm");
 const {extractRows}=await import("./page_extract.mjs");
 const selectors={
  grid:"table",row:"[role=row]",header:"[role=columnheader]",cell:"[role=gridcell]"
 };
 function element(type,{x=0,y=0,text="",attrs={}}={},children=[]){
  const node={children,localName:"div",text,attrs,
   matches:selector=>selector.split(",").map(part=>part.trim()).includes(selectors[type]),
   getAttribute:key=>attrs[key]??null,
   getBoundingClientRect:()=>({left:x,right:x+100,top:y,width:100,height:20}),
   querySelectorAll(selector){
    return children.flatMap(child=>[...(child.matches(selector)?[child]:[]),...child.querySelectorAll(selector)]);
   },
   closest(selector){return this.matches(selector)?this:this.parentElement?.closest(selector)??null;},
   contains(other){return other===node||children.some(child=>child.contains(other));}
  };
  for(const child of children)child.parentElement=node;
  return node;
 }
 function pane(x,label,value){
  return element("container",{},[
   element("row",{x,y:0},[element("header",{text:label})]),
   element("row",{x,y:20,attrs:{"aria-rowindex":"40"}},[element("cell",{text:value})])
  ]);
 }
 const grid=element("grid",{attrs:{"aria-rowcount":"100"}},[pane(0,"ID","39"),pane(100,"Name","Alpha")]);
 const root=element("root",{},[grid]);
 const document={querySelectorAll:selector=>root.querySelectorAll(selector),createTreeWalker(node){
  let emitted=false;
  return {nextNode(){
   if(emitted||!node.text)return null;
   emitted=true;
   return {nodeValue:node.text,parentElement:node};
  }};
 }};
 const result=await extractRows({evaluate:(fn,args)=>runInNewContext("("+fn.toString()+")(args)",{
  args,document,performance,NodeFilter:{SHOW_TEXT:4},getComputedStyle:()=>({display:"block",visibility:"visible"})
 })});
 assert.deepEqual(JSON.parse(JSON.stringify(result.rows)),[{row_index:0,cells:["39","Alpha"]}]);
 assert.deepEqual(Array.from(result.columns),["ID","Name"]);
 assert.equal(result.virtualized,true);
});

test("C22 the settle tracker sees same-document commits and filters app requests by origin and action",async()=>{
 const {createOutcomeTracker}=await import("./outcome_tracker.mjs");
 const page=new EventEmitter(),main={};
 const origin="https://fixture.invalid",destination=origin+"/next#content";
 let url=origin+"/start",now=100;
 Object.assign(page,{
  url:()=>url,mainFrame:()=>main,
  evaluate:async code=>({origin:1,count:0,documentUrl:origin+"/start",idle:1000,loading:false,
   ...(code.includes("requestAnimationFrame")?{surface:{document:true,stable:true}}:{})})
 });
 const tracker=createOutcomeTracker(page,{now:()=>now});
 const request=url=>({url:()=>url,resourceType:()=>"fetch"});
 const before=request(origin+"/earlier");
 page.emit("request",before);
 now=200;
 const mark=await tracker.begin();
 tracker.dispatched(mark);
 const other=request("https://other.invalid/fetch"),app=request(origin+"/data");
 page.emit("request",other);
 assert.equal((await tracker.readiness()).requests,false);
 page.emit("request",app);
 assert.equal((await tracker.readiness()).requests,true);
 const outcome=tracker.settleDestination(mark,{matches:value=>value===destination,maxMs:500,dispatchMs:5});
 queueMicrotask(()=>{
  now=230;
  url=destination;
  page.emit("framenavigated",main);
 });
 const result=await outcome;
 assert.equal(result.outcome,"destination_reached");
 assert.equal(result.facts.route_changed,true);
 assert.equal(result.phase_ms.url_change,30);
 page.emit("requestfinished",app);
 assert.equal((await tracker.readiness()).requests,false);
 tracker.dispose();
});

test("application readiness waits for a long request, and not for a stream, a long poll or one that was forgotten",async()=>{
 const {createOutcomeTracker}=await import("./outcome_tracker.mjs");
 const page=new EventEmitter(),main={};
 const origin="https://fixture.invalid";
 let now=1000;
 Object.assign(page,{
  url:()=>origin+"/mail",mainFrame:()=>main,
  evaluate:async code=>code.includes("document.fonts")?
   {document:true,layout:"stable",images:false,fonts:false,indicator:false}:
   {origin:1,count:0,documentUrl:origin+"/mail",idle:1000,loading:false}
 });
 const tracker=createOutcomeTracker(page,{now:()=>now,staleRequestMs:15000});
 const request=(path,type="fetch")=>({url:()=>origin+path,method:()=>"GET",resourceType:()=>type});
 const waits=async()=>(await tracker.readiness()).requests;
 // A report that takes a minute is what the page waits for until it is there.
 const report=request("/report");
 page.emit("request",report);
 for(let second=0;second<60;second+=20){assert.equal(await waits(),true,second+" s");now+=20_000;}
 assert.deepEqual(tracker.longRunning(),{requests:1,oldest_ms:60_000});
 page.emit("requestfinished",report);
 assert.equal(await waits(),false);
 // An event stream has answered and stays open.
 const events=request("/events");
 page.emit("request",events);
 page.emit("response",{headers:()=>({"content-type":"text/event-stream; charset=utf-8"}),request:()=>events});
 assert.equal(await waits(),false);
 // A long poll: open for long, and asked again as soon as it was answered.
 const poll=request("/poll","xhr");
 page.emit("request",poll);now+=25_000;
 assert.equal(await waits(),true,"the first time nobody can know");
 page.emit("requestfinished",poll);
 page.emit("request",request("/poll","xhr"));
 assert.equal(await waits(),false);
 // One that was never told to be over does not hold the page for good.
 page.emit("request",request("/lost"));now+=600_001;
 assert.equal(await waits(),false);
 page.emit("request",request("/data"));
 assert.equal(await waits(),true);
 tracker.dispose();
});

test("C24 readiness uses frame evidence for an already confirmed witness",async()=>{
 const origin="https://fixture.invalid",found={count:async()=>1,evaluateAll:async()=>true};
 let url=origin+"/";
 const page=Object.assign(new EventEmitter(),{
  url:()=>url,
  goto:async destination=>{url=destination;return {ok:()=>true,status:()=>200};},
  evaluate:async code=>code.includes("requestAnimationFrame")?
   {origin:1,count:0,idle:1000,loading:false,surface:{document:true,stable:true}}:
   {origin:1,count:0,idle:1000,loading:false},
  getByRole:()=>({filter:()=>({...found,and:()=>found})}),
  locator:()=>({count:async()=>0,evaluateAll:async()=>[]})
 });
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 assert.equal((await ui.navigate({surface:"page",path:"/confirmed"})).status,"OK");
 const result=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Ready"}],wait_ms:100});
 assert.equal(result.data.state,"READY");
});

test("targeted popup discovery wakes when the child commits its URL",async()=>{
 const origin="https://fixture.invalid";
 const page=new EventEmitter(),main={};
 let childUrl="about:blank";
 const frame={};
 const child=Object.assign(new EventEmitter(),{
  url:()=>childUrl,mainFrame:()=>frame,isClosed:()=>false,
  evaluate:async()=> "complete",title:async()=> "Child",waitForLoadState:async()=>{}
 });
 let committedAt;
 const element={
  ownerFrame:async()=>main,dispose:async()=>{},isEnabled:async()=>true,
  click:async()=>{
   page.emit("popup",child);
   setTimeout(()=>{
    childUrl=origin+"/child";
    committedAt=performance.now();
    child.emit("framenavigated",frame);
   },850);
  },
  evaluate:async fn=>fn({matches:()=>false,closest:selector=>selector?.includes("[target]")?{getAttribute:()=>"_blank"}:null,isConnected:true})
 };
 Object.assign(page,{
  url:()=>origin+"/",mainFrame:()=>main,
  evaluate:async code=>{
   const frames=typeof code==="string"&&code.includes("requestAnimationFrame");
   if(frames)await new Promise(resolve=>setImmediate(resolve));
   return {origin:1,count:0,idle:1000,loading:false,...(frames?{surface:{stable:true}}:{})};
  }
 });
 page.locator=selector=>selector==="aria-ref=e1"?{
  count:async()=>1,isVisible:async()=>true,elementHandle:async()=>element,evaluate:async()=>null
 }:{count:async()=>0};
 page.ariaSnapshotJSON=async()=>[{role:"button",name:"Open",ref:"e1",box:{x:10,y:10,width:30,height:30}}];
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{
  effectGate:createEffectGate(),openedPages:()=>childUrl===origin+"/child"?[{id:"child",page:child}]:[]
 });
 const observed=await ui.observe({view:"compact"});
 const result=await ui.act_ref({kind:"click",revision:observed.data.revision,
  ref:observed.data.items.find(item=>item.name==="Open").ref});
 assert.equal(result.status,"OK");
 assert.deepEqual(result.data.page_ids,["child"]);
 assert.ok(performance.now()-committedAt<600,"the child commit woke discovery before the deadline");
 assert.equal(child.listenerCount("framenavigated"),0);
});

test("readiness reports a closed page while waiting for a witness",async()=>{
 const origin="https://fixture.invalid",missing={count:async()=>0,evaluateAll:async()=>[]};
 let closed=false,waiting=false;
 const page=Object.assign(new EventEmitter(),{
  url:()=>origin+"/",isClosed:()=>closed,
  evaluate:async code=>{
   if(code.includes("requestAnimationFrame")&&!waiting){
    waiting=true;
    setImmediate(()=>{closed=true;page.emit("close");});
   }
   return {origin:1,count:0,idle:1000,loading:false};
  },
  getByRole:()=>({filter:()=>({...missing,and:()=>missing})}),locator:()=>missing
 });
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 const result=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Missing"}],wait_ms:1000});
 assert.deepEqual(result,{status:"BROWSER_UNAVAILABLE",data:{reason:"page_closed"}});
});

test("C24 an expired authorization takes precedence over a closed page",async()=>{
 const page=Object.assign(new EventEmitter(),{
  url:()=>"https://fixture.invalid/",isClosed:()=>true
 });
 const ui=createBrowserNavigation(page,"https://fixture.invalid",async()=>({authenticated:false}),{
  effectGate:createEffectGate()
 });
 assert.deepEqual(await ui.ready({target:{surface:"page"},
  witnesses:[{role:"heading",name:"Missing"}],wait_ms:0}),{status:"AUTH_REQUIRED"});
});

test("C24 the browser audit retains the page-close reason",()=>{
 assert.equal(browserOutcomeReason("browser_ready","BROWSER_UNAVAILABLE","page_closed"),"page_closed");
 assert.equal(browserOutcomeReason("browser_act_ref","OUTCOME_UNVERIFIED","page_closed"),"page_closed");
});

test("C33 readiness resamples a same-address replacement and refuses other destinations",async()=>{
 const origin="https://fixture.invalid",original=origin+"/requested";
 for(const [destination,expected] of [[original,"READY"],[origin+"/other","document_changed"],
   ["https://other.invalid/requested","document_changed"],[original,"FORBIDDEN"]]){
  let address=original,epoch=1,replaced=false;
  const main={url:()=>address};
  const page=Object.assign(new EventEmitter(),{
   url:()=>address,mainFrame:()=>main,
   evaluate:async()=>({origin:epoch,count:0,domLoaded:true,loading:false,idle:1000}),
   locator:selector=>({
    count:async()=>selector===credentialFields&&epoch===2&&expected==="FORBIDDEN"?1:0,
    evaluateAll:async()=>[]
   }),
   getByRole:()=>({filter:()=>({evaluateAll:async()=>true,count:async()=>{
    if(!replaced){
     replaced=true;epoch++;address=destination;
     page.emit("response",{request:()=>({
      isNavigationRequest:()=>true,resourceType:()=>"document",frame:()=>main
     })});
     page.emit("framenavigated",main);
    }
    return 1;
   }})})
  });
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}));
  const result=await ui.ready({target:{surface:"page",path:"/requested"},level:"document",
   witnesses:[{role:"heading",name:"Ready"}],wait_ms:1000});
  assert.equal(result.data?.state??result.data?.reason??result.status,expected,JSON.stringify(result));
 }
});

test("C33 readiness retries only navigation interruptions on a live page",async()=>{
 const origin="https://fixture.invalid";
 for(const [message,destination,closed,wait,expected] of [
  ["locator.evaluateAll: Execution context was destroyed, most likely because of a navigation",origin,false,1000,
   {status:"OK",state:"READY"}],
  ["locator.evaluateAll: Target closed during navigation",origin,false,1000,{status:"OK",state:"READY"}],
  ["locator.evaluateAll: Target closed during navigation",origin,true,1000,{status:"BROWSER_UNAVAILABLE",reason:"page_closed"}],
  ["locator.evaluateAll: Execution context was destroyed",origin+"/other",false,1000,
   {status:"SURFACE_NOT_OBSERVED",reason:"document_changed"}],
  ["locator.evaluateAll: Execution context was destroyed",origin,false,0,{status:"SURFACE_NOT_OBSERVED",reason:"document_changed"}],
  ["locator.evaluateAll: Target page, context or browser has been closed",origin,false,1000,{status:"BROWSER_UNAVAILABLE"}],
  ["locator.evaluateAll: Unexpected message: Execution context was destroyed",origin,false,1000,{status:"BROWSER_UNAVAILABLE"}]
 ]){
  let address=origin,reads=0;
  const found={count:async()=>1,evaluateAll:async()=>true};
  const page={url:()=>address,isClosed:()=>closed&&reads>0,
   getByRole:()=>({filter:()=>({...found,and:()=>found})}),
   locator:selector=>({count:async()=>0,...(selector==='[aria-busy="true"]:visible'?
    {evaluateAll:async()=>{
     if(reads++===0){address=destination;throw Error(message);}
     return [];
    }}:{})})};
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}));
  const result=await ui.ready({target:{surface:"page",path:"/"},level:"document",
   witnesses:[{role:"heading",name:"Ready"}],wait_ms:wait});
  assert.deepEqual({status:result.status,state:result.data?.state,reason:result.data?.reason},
   {state:undefined,reason:undefined,...expected},message);
  assert.equal(reads,expected.status==="OK"?2:1,message);
 }
});

test("C33 committed destination can change both the route and the document",async()=>{
 const {createOutcomeTracker}=await import("./outcome_tracker.mjs");
 const page=new EventEmitter(),main={};
 const start="https://fixture.invalid/start",destination="https://fixture.invalid/next";
 let address=start,epoch=1;
 Object.assign(page,{url:()=>address,mainFrame:()=>main,evaluate:async()=>({
  address,origin:epoch,count:0,documentUrl:address,idle:1000,loading:false
 })});
 const tracker=createOutcomeTracker(page);
 const mark=await tracker.begin();
 address=destination;epoch++;
 page.emit("framenavigated",main);
 const result=await tracker.settleDestination(mark,{matches:url=>url===destination,maxMs:500,dispatchMs:1});
 assert.equal(result.outcome,"destination_reached");
 assert.equal(result.facts.document_changed,true);
 assert.equal(result.facts.route_changed,true);
});

test("C33 rich fill compares structural lines and retains exact DOM-text checks",async t=>{
 const origin="https://fixture.invalid",frame={},page=new EventEmitter();
 const textNode=data=>({nodeType:3,data});
 const elementNode=(nodeName,childNodes=[],hidden=false)=>({nodeType:1,nodeName,childNodes,hidden});
 globalThis.getComputedStyle=child=>({display:child.nodeName==="DIV"?"block":"inline",visibility:"visible"});
 t.after(()=>{delete globalThis.getComputedStyle;});
 const node={isConnected:true,isContentEditable:true,childNodes:[],textContent:""};
 let fills=0;
 const element={
  ownerFrame:async()=>frame,dispose:async()=>{},isEnabled:async()=>true,isEditable:async()=>true,
  fill:async()=>{
   fills++;
   const visible=fills===1?"A\u00a0B":fills===2?"A\u00a0":"A\u00a0C";
   node.childNodes=[elementNode("SPAN",[textNode("editor metadata")],true),
    elementNode("DIV",[textNode(visible),elementNode("BR")])];
   node.textContent="editor metadata"+visible;
   if(fills===3){
    node.childNodes=[elementNode("DIV",[textNode("two  spaces")]),
     elementNode("DIV",[textNode(" and a trailing space\u00a0")])];
    node.textContent="two  spaces and a trailing space\u00a0";
   }
  },
  evaluate:async(fn,arg)=>fn(node,arg)
 };
 Object.assign(page,{url:()=>origin+"/editor",mainFrame:()=>frame,
  evaluate:async code=>({origin:1,count:fills,idle:1000,loading:false,
   ...(typeof code==="string"&&code.includes("requestAnimationFrame")?{surface:{document:true,stable:true}}:{})}),
  locator:selector=>selector==="aria-ref=e1"?{count:async()=>1,isVisible:async()=>true,elementHandle:async()=>element,
   evaluate:async()=>null}:{count:async()=>0},
  ariaSnapshotJSON:async()=>[{role:"textbox",name:"Editor",ref:"e1",box:{x:1,y:1,width:100,height:24}}]});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}));
 const observed=await ui.observe({view:"interactive"});
 const input={revision:observed.data.revision,ref:observed.data.items[0].ref,kind:"fill",text:"A B"};
 const confirmed=await ui.act_ref(input);
 assert.equal(confirmed.data?.outcome,"VALUE_CONFIRMED",JSON.stringify(confirmed));
 const changed=await ui.act_ref(input);
 assert.equal(changed.status,"OUTCOME_UNVERIFIED",JSON.stringify(changed));
 assert.equal(changed.data.outcome_facts.value_confirmed,false);
 const exact=await ui.act_ref({...input,text:"two  spaces and a trailing space "});
 assert.equal(exact.data?.outcome,"VALUE_CONFIRMED",JSON.stringify(exact));
 const rewritten=await ui.act_ref(input);
 assert.equal(rewritten.status,"OUTCOME_UNVERIFIED",JSON.stringify(rewritten));
 assert.equal(rewritten.data.outcome_facts.value_confirmed,false);
 assert.equal(fills,4);
});

test("C35 ready attributes time waiting for a busy region only in the journal",async()=>{
 const found={count:async()=>1,evaluateAll:async()=>true},origin="https://fixture.invalid";
 const page={url:()=>origin+"/",getByRole:()=>({filter:()=>({...found,and:()=>found})}),
  locator:selector=>({count:async()=>0,...(selector==='[aria-busy="true"]:visible'?
   {evaluateAll:async()=>[{role:"region",name:"Data"}]}:{})})};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 const call=createCallTiming();
 const result=await runCallTiming(call,()=>ui.ready({
  target:{surface:"page"},witnesses:[{role:"heading",name:"Shell"}],wait_ms:25
 }));
 assert.equal(result.data.state,"PARTIAL");
 assert.equal(result.phase_ms,undefined);
 assert.equal(result.data.phase_ms,undefined);
 const phases=finishCallTiming(call).phase_ms;
 assert.ok(phases.settle_content>0&&phases.settle_content<=phases.ready_wait,JSON.stringify(phases));
});

test("a navigation that becomes a download reports the download outcome even when the browser announces it late",async()=>{
 const origin="https://fixture.invalid",context=new EventEmitter();
 const transfer=createBrowserFileTransfer({ingest:async()=>({status:"FILE_QUOTA"})},undefined,undefined,()=>true);
 transfer.listen(context);
 const page={url:()=>origin+"/home",goto:async()=>{
   // The failed navigation is reported on the page channel; the download is announced on the browser channel afterwards.
   setTimeout(()=>context.emit("download",{path:async()=>"/spool/file",suggestedFilename:()=>"file.bin",
     url:()=>origin+"/file",cancel:async()=>{},delete:async()=>{},failure:async()=>null}),150);
   throw new Error("page.goto: Download is starting");
 }};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{transfer,artifacts:{list:()=>({status:"OK",data:{}}),put:async()=>({status:"OK"})}});
 const result=await ui.navigate({surface:"page",path:"/file"});
 assert.equal(result.status,"FILE_QUOTA",JSON.stringify(result));
 assert.deepEqual(result.data.download_failures,["FILE_QUOTA"]);
});

test("a navigation that fails without a download does not wait for a download announcement",async()=>{
 const origin="https://fixture.invalid",context=new EventEmitter();
 const transfer=createBrowserFileTransfer({ingest:async()=>({status:"OK",data:{}})},undefined,undefined,()=>true);
 transfer.listen(context);
 const page={url:()=>origin+"/home",goto:async()=>{throw new Error("page.goto: net::ERR_CONNECTION_RESET");}};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{transfer,artifacts:{list:()=>({status:"OK",data:{}}),put:async()=>({status:"OK"})}});
 const started=performance.now();
 const result=await ui.navigate({surface:"page",path:"/file"});
 assert.equal(result.status,"UPSTREAM_ERROR");
 assert.ok(performance.now()-started<1500,"an ordinary failure is not delayed by the download wait");
});

test("a public navigation reads the proxy's verdict only after the questions in flight are answered",async()=>{
 const origin="https://fixture.invalid";
 let verdict;
 const page={url:()=>origin+"/start",locator:()=>({count:async()=>0}),goto:async()=>{
   // The browser fails the tunnel at once; the proxy's answer to "was it refused?" is still on its way.
   setTimeout(()=>{verdict={status:"FORBIDDEN",reason:"destination_not_permitted"};},40);
   throw Error("page.goto: net::ERR_TUNNEL_CONNECTION_FAILED");
 }};
 let settles=0;
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{publicContext:true,effectGate:createEffectGate(),
   publicNavigation:()=>{const outcome=verdict;verdict=undefined;return outcome;},
   settleDenials:async()=>{settles++;await new Promise(resolve=>setTimeout(resolve,120));}});
 const result=await ui.navigate({surface:"page",url:origin+"/start"});
 assert.equal(result.status,"FORBIDDEN",JSON.stringify(result));
 assert.equal(result.reason,"destination_not_permitted");
 assert.ok(settles>=1);
});

// Real use (POC APAC, 2026-12-19): a Case's alert table was refused by the upstream (HTTP 403) every time, and each batch stopped at
// "PARTIAL" with a hint that said to wait longer and retry, so the caller waited and retried for a minute for data that was never
// coming. A refusal by the upstream that comes with a stopped readiness step now says to look once, report a confirmed retrieval
// failure and stop; a refusal that does not touch the page's data never stops a step that is ready.
function readinessBatch({failures,witnessCount,level}){
 const origin="https://fixture.invalid",none={count:async()=>0,evaluateAll:async()=>[]},found={count:async()=>witnessCount,evaluateAll:async()=>true};
 const page={url:()=>origin+"/home",goto:async()=>{},locator:()=>none,
   getByRole:()=>({filter:()=>({...found,and:()=>found})})};
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),requestFailures:()=>failures.splice(0)});
 return ui.batch({steps:[{op:"ready",args:{target:{surface:"page"},witnesses:[{role:"table",name:"Alerts"}],wait_ms:0,...(level?{level}:{})}}]});
}
const waitLonger=/wait longer, then retry/u;

test("a stopped readiness step that saw an upstream refusal says to report the retrieval failure and stop, not to wait and retry",async()=>{
 for(const status of [403,500]){
  const result=await readinessBatch({failures:[{mode:"AI",source:"upstream",status,category:"read"}],witnessCount:0});
  assert.equal(result.status,"PARTIAL");
  assert.equal(result.data.complete,false);
  assert.match(result.data.stop_reason,/^(PARTIAL|STILL_LOADING)$/u);
  assert.match(result.data.recovery,/report the retrieval failure and stop/u,String(status));
  assert.match(result.data.recovery,/unrelated background failure does not prove/u);
  assert.match(result.data.recovery,/Do not replay earlier steps/u);
  assert.doesNotMatch(result.data.recovery,waitLonger);
 }
});

test("a stopped readiness step keeps the wait-and-retry hint when the failures are not upstream refusals or there are none",async()=>{
 for(const failures of [[],[{mode:"AI",source:"policy",status:403,category:"read"}],[{mode:"AI",source:"relay",status:502,category:"read"}],
   [{mode:"AI",source:"upstream",status:302,category:"read"}]]){
  const result=await readinessBatch({failures,witnessCount:0});
  assert.equal(result.data.complete,false);
  assert.match(result.data.recovery,waitLonger,JSON.stringify(failures));
 }
});

test("an unrelated background 403 never stops a readiness step that is ready",async()=>{
 const result=await readinessBatch({failures:[{mode:"AI",source:"upstream",status:403,category:"read"}],witnessCount:1,level:"document"});
 assert.equal(result.status,"OK");
 assert.equal(result.data.complete,true,JSON.stringify(result).slice(0,500));
 assert.equal(result.data.results[0].data.state,"READY");
 assert.equal(result.data.recovery,undefined);
});
