import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {test} from "node:test";
import {createEffectGate} from "./effect_gate.mjs";
import {createOutcomeTracker} from "./outcome_tracker.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {browserDiagnosticsFor} from "./playwright_semantics.mjs";

const origin="https://fixture.invalid";
const text=data=>({nodeType:3,data});
const element=(nodeName,childNodes=[],style={},hidden=false)=>({nodeType:1,nodeName,childNodes,style,hidden});
const activity={origin:1,count:1,idle:1000,loading:false,domLoaded:true};
const surface={document:true,stable:true,framesAvailable:false};

test("rich fill records exactly one structural diagnostic per mismatch and preserves the verdict",async t=>{
 const previous=globalThis.getComputedStyle;
 globalThis.getComputedStyle=node=>({display:node.nodeName==="DIV"?"block":"inline",visibility:"visible",...node.style});
 t.after(()=>{
  if(previous===undefined)delete globalThis.getComputedStyle;
  else globalThis.getComputedStyle=previous;
 });
 const page=new EventEmitter(),frame={},events=[];
 const node={isConnected:true,isContentEditable:true,childNodes:[],textContent:"",
  querySelectorAll:()=>node.childNodes.flatMap(child=>child.childNodes??[]).filter(child=>child.nodeName==="BR")};
 const handle={ownerFrame:async()=>frame,dispose:async()=>{},isEnabled:async()=>true,isEditable:async()=>true,
  fill:async()=>{},evaluate:async(fn,arg)=>fn(node,arg)};
 Object.assign(page,{url:()=>origin+"/",mainFrame:()=>frame,
  evaluate:async code=>({...activity,...(typeof code==="string"&&code.includes("requestAnimationFrame")?
   {surface:{...surface,framesAvailable:true}}:{})}),
  locator:selector=>selector==="aria-ref=e1"?{count:async()=>1,isVisible:async()=>true,elementHandle:async()=>handle,
   evaluate:async()=>null}:{count:async()=>0},
  ariaSnapshotJSON:async()=>[{role:"textbox",name:"Editor",ref:"e1",box:{x:1,y:1,width:100,height:24}}]});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate(),onDiagnostic:event=>events.push(event)});
 const observed=await ui.observe({view:"interactive"});
 const fill=value=>ui.act_ref({revision:observed.data.revision,ref:observed.data.items[0].ref,kind:"fill",text:value});

 node.childNodes=[text("A B"),element("DIV",[element("BR")])];
 node.textContent="A B";
 assert.equal((await fill("A B")).data.outcome,"VALUE_CONFIRMED");
 assert.deepEqual(events,[]);

 node.childNodes.push(element("SPAN",[text("hidden")],{},true),element("SPAN",[],{display:"none"}),
  element("SPAN",[],{visibility:"hidden"}));
 node.textContent="A Bhidden";
 assert.equal((await fill("A B")).data.outcome,"VALUE_CONFIRMED");
 assert.deepEqual(events,[]);

 const mismatch=await fill("A C");
 assert.equal(mismatch.status,"OUTCOME_UNVERIFIED");
 assert.deepEqual(mismatch.data.outcome_facts,{dispatched:true,value_confirmed:false,field_kind:"rich_text",field_state:"changed"});
 assert.deepEqual(events,[{kind:"fill_rich_mismatch",lines_read:2,lines_asked:1,leading_blank:false,trailing_blank:true,
  blank_lines_read:1,blank_lines_asked:0,hidden_nodes:3,zero_width:0,nbsp:0,text_content_length_delta:6,
  lines_length_delta:1,first_diff_line:0,first_diff_kind:"other",child_blocks:1,br_count:1}]);

 const cases=[
  ["A B\n\n","A B\n",{first_diff_kind:"extra",first_diff_line:2,blank_lines_read:2}],
  ["A B\n","A B\n\n",{first_diff_kind:"missing",first_diff_line:2}],
  ["A B\n\u00a0\n","A B",{first_diff_kind:"extra",first_diff_line:1,blank_lines_read:1,lines_length_delta:3}],
  ["A\u00a0B\u200b","A B",{first_diff_kind:"other",zero_width:1,nbsp:1,lines_length_delta:1}],
  ["AB","A B",{first_diff_kind:"spaces",zero_width:0,nbsp:0,lines_length_delta:-1}],
  ["a b","A B",{first_diff_kind:"case",zero_width:0,nbsp:0,lines_length_delta:0}],
  ["A B","A B\nC",{first_diff_kind:"missing",first_diff_line:1,lines_asked:2,lines_length_delta:-2}],
  ["X".repeat(1100),"A B",{text_content_length_delta:999,lines_length_delta:999}]
 ];
 for(const [actual,asked,shape] of cases){
  node.childNodes=[text(actual)];
  node.textContent=actual;
  const before=events.length;
  assert.equal((await fill(asked)).status,"OUTCOME_UNVERIFIED");
  assert.equal(events.length,before+1);
  for(const [key,value] of Object.entries(shape))assert.equal(events.at(-1)[key],value,key);
 }
 assert.deepEqual(browserDiagnosticsFor(page).filter(event=>event.kind==="fill_rich_mismatch"),events);
});

function trackerFixture(){
 const page=new EventEmitter(),frame={},events=[];
 let clock=0,closed=false;
 Object.assign(page,{url:()=>origin+"/",mainFrame:()=>frame,isClosed:()=>closed,
  evaluate:async()=>({...activity,surface})});
 const tracker=createOutcomeTracker(page,{now:()=>clock,onDiagnostic:event=>events.push(event)});
 const request=(type,url=origin+"/resource")=>{
  const value={resourceType:()=>type,url:()=>url};
  page.emit("request",value);
  return value;
 };
 return {page,tracker,events,request,at:time=>{clock=time;},close:()=>{closed=true;page.emit("close");}};
}

test("settle, destination and network each emit a single deadline snapshot of current in-flight requests",async()=>{
 const {tracker,events,request,at,page}=trackerFixture();
 request("font"); // Stale by the deadline.
 at(1000);
 request("stylesheet");
 at(11000);
 request("xhr","https://other.invalid/resource");
 at(14000);
 const mark=await tracker.begin();
 tracker.dispatched(mark);
 request("fetch"); // Same clock tick as dispatch, but later in request order.
 request("manifest","https://other.invalid/resource");
 request("eventsource");
 const finished=request("image");
 page.emit("requestfinished",finished);
 at(15500);
 request("script");
 at(16000);
 await tracker.settle(mark,{maxMs:12});
 await tracker.settleDestination(mark,{maxMs:12,matches:()=>false,dispatchMs:0});
 await tracker.settleNetwork(12);
 assert.equal(tracker.inFlight(),5);
 const expected={kind:"settle_ceiling_pending",total:5,document:0,xhr:1,fetch:1,script:1,stylesheet:1,image:0,font:0,
  other:1,age_lt_1s:1,age_1_5s:2,age_5_15s:2,same_origin:3,cross_origin:2,
  started_after_dispatch:3,started_before_dispatch:2,ceiling_ms:12,page_quiet_ms:1000};
 assert.deepEqual(events,[expected,expected,{...expected,page_quiet_ms:-1}]);
});

test("request diagnostics stay silent on matched destination, page close and a deadline with no pending requests",async()=>{
 const {tracker,events,request,close}=trackerFixture();
 const mark=await tracker.begin();
 await tracker.settle(mark,{maxMs:5});
 request("fetch");
 const result=await tracker.settleDestination(mark,{maxMs:100,matches:()=>true,dispatchMs:0});
 assert.equal(result.outcome,"destination_reached");
 const settling=tracker.settle(mark,{maxMs:100});
 queueMicrotask(close);
 await settling;
 assert.deepEqual(events,[]);
});

test("ready emits only when its own deadline ends the wait with a request in flight",async()=>{
 const {page,request}=trackerFixture();
 const events=[],found={count:async()=>1,evaluateAll:async()=>true};
 Object.assign(page,{getByRole:()=>({filter:()=>({...found,and:()=>found})}),
  locator:selector=>({count:async()=>0,...(selector==='[aria-busy="true"]:visible'?{evaluateAll:async()=>[]}:{})})});
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
  {effectGate:createEffectGate(),onDiagnostic:event=>events.push(event)});
 const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Shell"}],wait_ms:25};
 request("fetch");
 const deadline=await ui.ready(input);
 assert.equal(deadline.status,"OK");
 assert.notEqual(deadline.data.state,"READY");
 assert.equal(events.length,1);
 assert.equal(events[0].total,1);
 assert.equal(events[0].ceiling_ms,25);
 assert.equal(events[0].started_before_dispatch,1);
 assert.deepEqual(browserDiagnosticsFor(page),events);
 const early=await ui.ready({...input,level:"document"});
 assert.equal(early.data.state,"READY");
 assert.equal(events.length,1);
});
