import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {serveUnder} from "./call_signal.mjs";

// An AI client looks at the page after nearly everything it does. `then_observe` puts that look into the call that acted. What it
// may never do: say something about the action that the action did not say, hide that the action failed, send anything twice, or
// show what an observation of its own would not have shown.
const html=`<!doctype html><meta charset=utf-8><title>orders</title><body>
<label>Name <input id="name"></label><label>City <input id="city"></label><label>Note <input id="note"></label>
<label><input id="agree" type="checkbox"> Agree</label>
<button id="go">Search</button><button id="gone">Remove</button><button id="ask">Ask</button><button id="none" disabled>Not yet</button>
<table aria-label="Orders"><thead><tr><th>ID</th><th>State</th></tr></thead><tbody id="rows"></tbody></table>
<script>
window.log=[];
const at=id=>document.getElementById(id);
for(const id of ["name","city","note"])at(id).addEventListener("input",()=>log.push(id+"="+at(id).value));
at("go").onclick=()=>{log.push("go "+at("name").value+"/"+at("city").value);setTimeout(()=>{at("rows").innerHTML="<tr><td>7</td><td>Open</td></tr><tr><td>8</td><td>Closed</td></tr>";},120);};
at("gone").onclick=()=>{log.push("gone");at("gone").remove();};
at("ask").onclick=()=>{log.push("ask");confirm("Sure?");};
</script>`;

async function withPage(body,{control=()=>true}={}){
 const server=createServer((_request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(html);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:control()}),{effectGate:createEffectGate(),downloadBrowserOriginal:async()=>assert.fail("nothing to fetch")});
  await page.goto(origin+"/");
  const call=(run,signal=new AbortController().signal,until=null)=>serveUnder(signal,run,until);
  const refs=async()=>{
   const seen=await ui.observe({view:"interactive"});
   assert.equal(seen.status,"OK",JSON.stringify(seen).slice(0,300));
   return {revision:seen.data.revision,ref:name=>seen.data.items.find(item=>item.name===name)?.ref??assert.fail(name)};
  };
  await body({page,ui,call,refs,origin,log:()=>page.evaluate(()=>window.log)});
 }finally{await browser.close();await new Promise(resolve=>server.close(resolve));}
}

test("an action and the look at what came of it are one call",{timeout:60000},async()=>{
 await withPage(async({ui,call,refs,log})=>{
  const seen=await refs();
  const result=await call(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Search"),kind:"click",then_observe:{view:"rows",table_name:"Orders"}}));
  assert.equal(result.status,"OK",JSON.stringify(result).slice(0,400));
  assert.equal(result.observation.status,"OK");
  assert.match(JSON.stringify(result.observation.data),/Closed/u,"the rows that came late are in it");
  assert.equal(result.data.outcome_facts.dom_changed,true);
  assert.deepEqual(await log(),["go /"]);
  // Its revision and references are good for the next step, as those of an observation are.
  const again=await call(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Name"),kind:"fill",text:"a",then_observe:{view:"interactive",since:seen.revision}}));
  assert.equal(again.observation.status,"OK",JSON.stringify(again).slice(0,300));
  assert.equal(typeof again.observation.data.revision,"string");
  assert.notEqual(again.observation.data.revision,seen.revision);
 });
});

test("a look that is not one is refused before anything is sent",{timeout:60000},async()=>{
 await withPage(async({ui,call,refs,log})=>{
  const seen=await refs(),click={revision:seen.revision,ref:seen.ref("Search"),kind:"click"};
  for(const then of [null,"interactive",[],{},{view:"preview"},{view:"changes"},{view:"region"},{view:"text"},{view:"rows",since:seen.revision},{view:"interactive",wait_ms:5},
    {view:"rows",limit:0},{view:"target"},{view:"overview"},{view:"content",limit:3},{view:"interactive",limit:3},{view:"interactive",cursor:seen.revision},{view:"__proto__"},{view:"constructor"}]){
   for(const run of [()=>ui.act_ref({...click,then_observe:then}),()=>ui.scroll({pixels:100,then_observe:then}),
     ()=>ui.batch({steps:[{op:"act_ref",args:click}],then_observe:then}),()=>ui.act_point({revision:seen.revision,x:5,y:5,kind:"click",then_observe:then})])
    assert.equal((await call(run)).status,"INVALID_INPUT",JSON.stringify(then));
  }
  // Inside a step there is no look: it belongs to the batch.
  assert.equal((await call(()=>ui.batch({steps:[{op:"act_ref",args:{...click,then_observe:{view:"interactive"}}}]}))).status,"INVALID_INPUT");
  assert.deepEqual(await log(),[]);
 });
});

test("an action that failed says so, and the look shows why",{timeout:60000},async()=>{
 await withPage(async({page,ui,call,refs,log})=>{
  const seen=await refs();
  await page.evaluate(()=>document.getElementById("go").remove());
  const result=await call(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Search"),kind:"click",then_observe:{view:"interactive"}}));
  assert.notEqual(result.status,"OK");
  assert.equal(result.observation.status,"OK");
  assert.ok(!result.observation.data.items.some(item=>item.name==="Search"));
  assert.deepEqual(await log(),[]);
 });
});

test("nothing is shown to a caller who lost control, or while a dialog waits",{timeout:60000},async()=>{
 let mine=true;
 await withPage(async({ui,call,refs,log})=>{
  let seen=await refs();
  const asked=await call(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Ask"),kind:"click",then_observe:{view:"interactive"}}));
  if(asked.data?.dialog)assert.equal(asked.observation,undefined);
  await call(()=>ui.dialog?.({action:"status"}));
  if(asked.data?.dialog)await call(()=>ui.dialog({action:"dismiss",dialog_id:asked.data.dialog.dialog_id}));
  seen=await refs();
  mine=false;
  const refused=await call(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Search"),kind:"click",then_observe:{view:"interactive"}}));
  assert.equal(refused.status,"AUTH_REQUIRED");
  assert.equal(refused.observation,undefined);
  assert.ok(!(await log()).some(line=>line.startsWith("go ")));
 },{control:()=>mine});
});

test("a caller whose time runs out still learns what became of the action",{timeout:60000},async()=>{
 await withPage(async({ui,call,refs,log})=>{
  const seen=await refs();
  const result=await call(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Search"),kind:"click",then_observe:{view:"interactive"}}),undefined,performance.now()+900);
  assert.equal(result.status,"OK",JSON.stringify(result).slice(0,300));
  assert.deepEqual(result.observation,{status:"DEADLINE_REACHED"});
  assert.deepEqual(await log(),["go /"]);
 });
});

test("the look takes the compact view as well, and a batch in which nobody named the revision says so",{timeout:60000},async()=>{
 await withPage(async({ui,call,refs,log})=>{
  const seen=await refs(),click={ref:seen.ref("Search"),kind:"click"};
  const result=await call(()=>ui.act_ref({revision:seen.revision,...click,then_observe:{view:"compact"}}));
  assert.equal(result.observation.data.view,"compact",JSON.stringify(result).slice(0,300));
  assert.equal((await log()).length,1);
  const steps=[{op:"observe",args:{view:"interactive"}},{op:"act_ref",args:click}];
  const refused=await call(()=>ui.batch({steps}));
  assert.equal(refused.status,"INVALID_INPUT");
  assert.deepEqual(refused.data,{effect:"none",step:1,field:"steps[1].args.revision",reason:"the_first_step_that_acts_names_the_revision"});
  const {ref,...nameless}=click;
  assert.deepEqual((await call(()=>ui.batch({steps:[{op:"act_ref",args:{revision:seen.revision,...nameless}}]}))).data,
   {effect:"none",step:0,field:"steps[0].args.ref",reason:"a_step_on_a_page_names_its_control"});
  for(const steps of [[null],[{op:"act_ref"}],[{op:"act_ref",args:null}]])assert.equal((await call(()=>ui.batch({steps}))).status,"INVALID_INPUT");
  const desktops=await call(()=>ui.act_ref({revision:seen.revision,...click,then_observe:{view:"preview"}}));
  assert.deepEqual(desktops,{status:"INVALID_INPUT",data:{effect:"none",field:"then_observe.view",reason:"this_is_a_page",allowed:["interactive","compact","content","rows"]}});
  assert.equal((await log()).length,1,"nothing was sent");
 });
});

test("select with the text of an option picks it, and is refused where there is nothing to pick from",{timeout:60000},async()=>{
 await withPage(async({page,ui,call,refs})=>{
  await page.evaluate(()=>document.body.insertAdjacentHTML("beforeend",
    `<label>Level<select id=level><option>Low</option><option>High</option></select></label><div role=tablist><button role=tab aria-selected=false id=tab>Notes</button></div>`));
  const level=()=>page.evaluate(()=>document.querySelector("#level").value);
  const seen=await refs(),pick=(name,text)=>({revision:seen.revision,ref:seen.ref(name),kind:"select",...(text?{text}:{})});
  const one=await call(()=>ui.act_ref(pick("Level","High")));
  assert.equal(one.data.outcome,"OPTION_CONFIRMED",JSON.stringify(one));
  assert.equal(await level(),"High");
  const next=await refs();
  const many=await call(()=>ui.batch({steps:[{op:"act_ref",args:{revision:next.revision,ref:next.ref("Level"),kind:"select",text:"Low"}},
    {op:"act_target",args:{target:{role:"combobox",name:"Level"},kind:"select",text:"High"}}]}));
  assert.equal(many.data.complete,true,JSON.stringify(many));
  assert.equal(await level(),"High");
  const last=await refs(),tab={revision:last.revision,ref:last.ref("Notes"),kind:"select"};
  assert.notEqual((await call(()=>ui.act_ref({...tab,text:"Notes"}))).status,"OK");
  assert.notEqual((await call(()=>ui.act_ref({...tab,ref:last.ref("Level"),text:"No such level"}))).status,"OK");
  assert.equal((await call(()=>ui.act_ref({...tab,text:"x".repeat(257)}))).status,"INVALID_INPUT");
  assert.equal(await level(),"High");
 });
});

test("a batch looks once, after its last step, also when it stopped",{timeout:60000},async()=>{
 await withPage(async({ui,call,refs,log})=>{
  const seen=await refs(),step=(name,kind,more={})=>({op:"act_ref",args:{revision:seen.revision,ref:seen.ref(name),kind,...more}});
  const done=await call(()=>ui.batch({steps:[step("Name","fill",{text:"Ada"}),step("City","fill",{text:"Bonn"}),step("Agree","check",{checked:true}),step("Search","click")],
   then_observe:{view:"rows",table_name:"Orders"}}));
  assert.equal(done.data.complete,true,JSON.stringify(done).slice(0,600));
  assert.match(JSON.stringify(done.observation.data),/Closed/u);
  assert.deepEqual(await log(),["name=Ada","city=Bonn","go Ada/Bonn"],"each of them once and in this order");
  const next=await refs(),late=(name,kind,more={})=>({op:"act_ref",args:{revision:next.revision,ref:next.ref(name),kind,...more}});
  const stopped=await call(()=>ui.batch({steps:[late("Remove","click"),late("Not yet","click"),late("Search","click")],then_observe:{view:"interactive"}}));
  assert.equal(stopped.data.complete,false);
  assert.equal(stopped.status,"PARTIAL");
  assert.equal(stopped.data.not_executed,1);
  assert.equal(stopped.observation.status,"OK");
  assert.ok(!stopped.observation.data.items.some(item=>item.name==="Remove"));
  assert.equal((await log()).filter(line=>line.startsWith("go ")).length,1,"what follows the step that stopped was not sent");
 });
});

test("twelve steps are a batch and thirteen are not",{timeout:60000},async()=>{
 await withPage(async({ui,call})=>{
  const steps=n=>Array.from({length:n},()=>({op:"scroll",args:{pixels:10}}));
  assert.equal((await call(()=>ui.batch({steps:steps(12)}))).data.complete,true);
  assert.equal((await call(()=>ui.batch({steps:steps(13)}))).status,"INVALID_INPUT");
  assert.equal((await call(()=>ui.batch({steps:[{op:"scroll",args:{pixels:0}}]}))).status,"INVALID_INPUT");
 });
});

test("a revision is written once in a batch and holds for the steps after it",{timeout:60000},async()=>{
 await withPage(async({ui,call,refs,log})=>{
  const seen=await refs(),fill=(name,text,more={})=>({op:"act_ref",args:{ref:seen.ref(name),kind:"fill",text,...more}});
  assert.equal((await call(()=>ui.batch({steps:[fill("Name","Ada"),fill("City","Bonn",{revision:seen.revision})]}))).status,"INVALID_INPUT");
  assert.deepEqual(await log(),[]);
  const done=await call(()=>ui.batch({steps:[fill("Name","Ada",{revision:seen.revision}),fill("City","Bonn")]}));
  assert.equal(done.data.complete,true,JSON.stringify(done).slice(0,500));
  assert.deepEqual(await log(),["name=Ada","city=Bonn"]);
  // Taken over, it is checked like one that was written: after a new document it is no longer good.
  const gone=await call(()=>ui.batch({steps:[fill("Name","Eve",{revision:seen.revision}),{op:"navigate",args:{path:"/page"}},fill("City","Rome")]}));
  assert.equal(gone.data.complete,false);
  assert.equal(gone.data.stop_reason,"STALE_REFERENCE",JSON.stringify(gone).slice(0,600));
 });
});

test("fields filled in a row are not each waited for, and the page still gets its say about them",{timeout:60000},async()=>{
 await withPage(async({page,ui,call,refs,log})=>{
  let seen=await refs();
  const fill=(name,text)=>({op:"act_ref",args:{revision:seen.revision,ref:seen.ref(name),kind:"fill",text}});
  const form=()=>ui.batch({steps:[fill("Name","Ada"),fill("City","Bonn"),fill("Note","x")]});
  const filled=await call(form);
  assert.equal(filled.data.complete,true);
  // What is asked is how long the page is watched after each field, and not how long this machine takes to type into three of them.
  // A field by itself is watched for 700 ms and more.
  const watched=filled.data.results.map(result=>result.phase_ms.page_settle);
  assert.ok(watched[0]<400&&watched[1]<400&&watched[2]>=690,`the page was watched for ${watched.join(", ")} ms`);
  assert.deepEqual(await log(),["name=Ada","city=Bonn","note=x"]);
  // A field that is filled again holds what it was given last, and nothing is wrong with that.
  const twice=await call(()=>ui.batch({steps:[fill("Name","one"),fill("City","two"),fill("Name","three")]}));
  assert.equal(twice.data.complete,true,JSON.stringify(twice).slice(0,500));
  // The page takes the first value back a while after it was filled. That is found, and it is that step that did not do what it said.
  await page.evaluate(()=>{const name=document.getElementById("name");name.value="";name.addEventListener("input",()=>setTimeout(()=>{name.value="reset";},450),{once:true});});
  seen=await refs();
  const undone=await call(form);
  assert.equal(undone.data.complete,false,JSON.stringify(undone).slice(0,500));
  assert.equal(undone.data.stop_reason,"OUTCOME_UNVERIFIED");
  assert.equal(undone.data.stopped_at,0);
  assert.equal(undone.data.results[0].status,"OUTCOME_UNVERIFIED");
  assert.equal(undone.data.results[0].data.outcome_facts.value_confirmed,false);
  assert.equal((await log()).filter(line=>line==="name=Ada").length,2,"it was not filled a second time by itself");
 });
});

test("a field that only comes after the one before it is waited for and filled once",{timeout:60000},async()=>{
 await withPage(async({page,ui,call})=>{
  await page.evaluate(()=>{
   document.getElementById("name").addEventListener("input",()=>setTimeout(()=>{
    const label=document.createElement("label");label.innerHTML='Street <input id="street">';document.body.prepend(label);
    document.getElementById("street").addEventListener("input",()=>log.push("street"));
   },300),{once:true});
  });
  const to=(name,text)=>({op:"act_target",args:{target:{role:"textbox",name},kind:"fill",text}});
  const done=await call(()=>ui.batch({steps:[to("Name","Ada"),to("Street","Main")]}));
  assert.equal(done.data.complete,true,JSON.stringify(done).slice(0,500));
  assert.equal(await page.locator("#street").inputValue(),"Main");
  assert.equal((await page.evaluate(()=>window.log)).filter(line=>line==="street").length,1);
 });
});

test("a sign-in that ends during the first click keeps its delivery warning",async()=>{
 let mine=true;
 await withPage(async({page,ui,call,refs,log})=>{
  const seen=await refs();
  await page.exposeFunction("endSession",()=>{mine=false;});
  await page.evaluate(()=>document.querySelector("#go").addEventListener("click",()=>window.endSession()));
  const step={op:"act_ref",args:{revision:seen.revision,ref:seen.ref("Search"),kind:"click"}};
  const result=await call(()=>ui.batch({steps:[step,step]}));
  assert.deepEqual(await log(),["go /"]);
  assert.equal(result.data?.stop_reason,"AUTH_REQUIRED");
  assert.equal(result.data.results[0].dispatched,"unknown");
  assert.equal(result.data.not_executed,1);
 },{control:()=>mine});
});

test("a late observation releases the page before the answer",async()=>{
 await withPage(async({page,ui,call,refs})=>{
  const seen=await refs();
  const locator=page.locator.bind(page);
  let pending=false,started=false;
  page.locator=(...args)=>{
   const loc=locator(...args),count=loc.count.bind(loc);
   loc.count=async()=>{
    if(!started&&await page.evaluate(()=>window.log.length)){
     started=pending=true;
     await new Promise(resolve=>setTimeout(resolve,4200));
     pending=false;
    }
    return count();
   };
   return loc;
  };
  const result=await call(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Search"),kind:"click",then_observe:{view:"interactive"}}),undefined,performance.now()+4500);
  assert.equal(started,true);
  assert.equal(pending,false);
  assert.equal(result.observation.status,"DEADLINE_REACHED");
  await refs();
 });
});

test("takeover during the first of eight clicks keeps just that click",async()=>{
 await withPage(async({page,ui,refs,log})=>{
  const seen=await refs(),take=new AbortController();
  await page.exposeFunction("take",()=>take.abort());
  await page.evaluate(()=>document.querySelector("#go").addEventListener("click",()=>window.take()));
  const step={op:"act_ref",args:{revision:seen.revision,ref:seen.ref("Search"),kind:"click"}};
  const answer=await serveUnder(new AbortController().signal,()=>ui.batch({steps:Array(8).fill(step),then_observe:{view:"interactive"}}),null,take.signal);
  assert.deepEqual(await log(),["go /"]);
  assert.equal(answer.data.stop_reason,"HUMAN_CONTROL");
  assert.equal(answer.data.results[0].status,"OK");
  assert.equal(answer.data.not_executed,7);
  assert.equal(answer.observation,undefined);
  await refs();
 });
});

test("a person who asks for control while a step prepares its click is the reason of the stop, not the time",async()=>{
 await withPage(async({page,ui,refs,log})=>{
  const seen=await refs(),take=new AbortController();
  await page.exposeFunction("take",()=>take.abort());
  // The step looks at the scroll positions around its control just before it presses.
  await page.evaluate(()=>{
   const go=document.querySelector("#go"),parent=Object.getOwnPropertyDescriptor(Node.prototype,"parentElement")??Object.getOwnPropertyDescriptor(Element.prototype,"parentElement");
   Object.defineProperty(go,"parentElement",{configurable:true,get(){window.take();return parent.get.call(this);}});
  });
  const step={op:"act_ref",args:{revision:seen.revision,ref:seen.ref("Search"),kind:"click"}};
  const answer=await serveUnder(new AbortController().signal,()=>ui.batch({steps:[step,step]}),null,take.signal);
  assert.equal(take.signal.aborted,true);
  assert.equal(answer.data.stop_reason,"HUMAN_CONTROL",JSON.stringify(answer));
  assert.ok((await log()).length<=1);
 });
});

test("one action that was let in ends with its own answer though a person asks for control, and nobody looks after it",async()=>{
 await withPage(async({ui,refs,log})=>{
  const seen=await refs(),take=new AbortController();
  take.abort();
  const under=run=>serveUnder(new AbortController().signal,run,null,take.signal);
  const answer=await under(()=>ui.act_ref({revision:seen.revision,ref:seen.ref("Search"),kind:"click",then_observe:{view:"interactive"}}));
  assert.equal(answer.status,"OK",JSON.stringify(answer));
  assert.equal(answer.observation,undefined);
  assert.deepEqual(await log(),["go /"]);
  const none=await under(()=>ui.batch({steps:[{op:"observe",args:{view:"interactive"}}]}));
  assert.equal(none.data.stop_reason,"HUMAN_CONTROL");
  assert.equal(none.data.not_executed,1);
 });
});
