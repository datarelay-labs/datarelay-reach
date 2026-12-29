// What is acted on and what is read is what the caller was shown, also when the page moves things meanwhile.
import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";

const origin="https://fixture.invalid";
async function withPage(pages,run){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:pages[new URL(route.request().url()).pathname]??""}));
   await page.goto(origin+"/home");
   await run(page,createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()}));
 }finally{await browser.close();}
}
const table=`<table><caption>Hosts</caption><thead><tr><th>Name</th><th>State</th></tr></thead><tbody>
<tr><td>alpha</td><td>up</td></tr><tr><td>beta</td><td>down</td></tr></tbody></table>`;

test("a row that was found by its value is not taken for the row that its element shows later",{timeout:30000},()=>withPage({"/home":table},async(page,ui)=>{
 const find=async value=>{
   const {status,data}=await ui.observe({view:"rows",table_name:"Hosts",match:{column:"Name",value}});
   assert.equal(status,"OK");
   assert.equal(data.rows.length,1);
   return {revision:data.revision,ref:data.rows[0].ref};
 };
 const beta=await find("beta");
 assert.ok(beta.ref);
 const read=async row=>ui.observe({view:"region",...row});
 assert.match((await read(beta)).data.text,/beta/u);
 // Sorted as a table does that keeps its rows and only fills them anew.
 await page.evaluate(()=>{
   const cells=[...document.querySelectorAll("td")],text=cells.map(cell=>cell.textContent);
   cells.forEach((cell,index)=>{cell.textContent=text[(index+2)%4];});
 });
 const after=await read(beta);
 assert.equal(after.status,"STALE_REFERENCE",JSON.stringify(after));
 assert.equal((await ui.act_ref({...beta,kind:"scroll"})).status,"STALE_REFERENCE");
 assert.match((await read(await find("beta"))).data.text,/beta[\s|]+down/u);
}));

test("a press at a point does not reach a control that came over it after the page was looked at",{timeout:30000},()=>withPage({"/home":`
<style>body{margin:0}button{position:absolute;left:20px;top:20px;width:160px;height:40px}</style>
<button id="open" onclick="pressed.push('open')">Open report</button><script>window.pressed=[]</script>`},async(page,ui)=>{
 const look=async()=>(await ui.observe({view:"interactive"})).data.revision;
 const press=async revision=>(await ui.act_point({revision,x:100,y:40,kind:"click"})).status;
 const pressed=()=>page.evaluate(()=>window.pressed.splice(0));
 assert.equal(await press(await look()),"OK");
 assert.deepEqual(await pressed(),["open"]);
 // The page draws the same button anew: still what was meant.
 let revision=await look();
 await page.evaluate(()=>{const old=document.getElementById("open");old.replaceWith(old.cloneNode(true));});
 assert.equal(await press(revision),"OK");
 assert.deepEqual(await pressed(),["open"]);
 // Another one comes over it.
 revision=await look();
 await page.evaluate(()=>{
   const other=document.createElement("button");
   other.id="delete";other.textContent="Delete report";other.onclick=()=>window.pressed.push("delete");
   document.body.append(other);
 });
 assert.equal(await press(revision),"STALE_REFERENCE");
 assert.deepEqual(await pressed(),[]);
 // Looked at again it is what the caller sees.
 assert.equal(await press(await look()),"OK");
 assert.deepEqual(await pressed(),["delete"]);
}));

test("text that a page keeps as a secret is left out of every way to read it",{timeout:30000},()=>withPage({"/home":`<main><h1>Account</h1>
<p>Visible words</p>
<span id="secretLabel" style="display:none">Password</span><div role="textbox" contenteditable aria-labelledby="secretLabel">canary-six</div>
<div role="textbox" contenteditable="true" aria-label="Password">canary-one</div>
<section><p data-secret>canary-two</p></section>
<table><caption>Keys</caption><thead><tr><th>Name</th><th>Value</th></tr></thead>
<tbody><tr><td>first</td><td><span data-secret>canary-three</span></td></tr>
<tr><td>second</td><td>key <input aria-label="API key" value="canary-four"></td></tr></tbody></table>
<button>Copy <span data-secret>canary-five</span></button></main>`},async(page,ui)=>{
 const seen=[];
 const see=async input=>{
   const result=await ui.observe(input);
   assert.equal(result.status,"OK",JSON.stringify(result));
   seen.push(JSON.stringify(result));
   return result.data;
 };
 const content=await see({view:"content"});
 assert.match(content.text,/Visible words/u);
 await see({view:"overview"});
 const rows=await see({view:"rows",table_name:"Keys"});
 assert.equal(rows.rows[0].cells[0],"first");
 const matched=await see({view:"rows",table_name:"Keys",match:{column:"Name",value:"first"}});
 const region=await see({view:"region",revision:matched.revision,ref:matched.rows[0].ref});
 assert.match(region.text,/first/u);
 for(const text of seen)assert.doesNotMatch(text,/canary/u);
 for(const view of ["compact","interactive"]){
   const text=JSON.stringify(await ui.observe({view}));
   assert.doesNotMatch(text,/canary/u,view);
   assert.match(text,/Copy \[withheld\]/u,"the rest of the name is there");
 }
}));

test("readiness is asked of the frame that is named, and says what it still waits for",{timeout:30000},()=>withPage({
 "/home":'<main><h1>Portal</h1><iframe src="/app"></iframe></main>',
 "/app":'<section aria-busy="true"><h2>Equipment loaded</h2></section>'
},async(page,ui)=>{
 const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Equipment loaded"}],wait_ms:0};
 assert.equal((await ui.ready(input)).data.witnesses_confirmed,0,"without a frame it is the main document that is asked");
 const busy=await ui.ready({...input,frame:[0]});
 assert.equal(busy.data.state,"PARTIAL");
 assert.equal(busy.data.reason,"busy_region");
 await page.frames()[1].evaluate(()=>document.querySelector("section").removeAttribute("aria-busy"));
 const ready=await ui.ready({...input,frame:[0],wait_ms:3000});
 assert.equal(ready.data.state,"READY",JSON.stringify(ready.data));
 assert.equal((await ui.ready({...input,frame:[3]})).data.witnesses_confirmed,0,"a frame that is not there confirms nothing");
 assert.equal((await ui.ready({...input,frame:[]})).status,"INVALID_INPUT");
}));

test("a row recycled between extraction and pinning gets no reference",()=>withPage({"/home":table},async(page,ui)=>{
 const evaluate=page.evaluateHandle.bind(page);
 page.evaluateHandle=async(fn,args)=>{
  const held=await evaluate(fn,args);
  if(args?.[1]?.hold){
   const pin=held.evaluateHandle.bind(held);
   held.evaluateHandle=async(...args)=>{
    await page.evaluate(()=>document.querySelector("td").textContent="recycled");
    return pin(...args);
   };
  }
  return held;
 };
 const result=await ui.observe({view:"rows",table_name:"Hosts",match:{column:"Name",value:"alpha"}});
 assert.equal(result.data.rows[0].cells[0],"alpha");
 assert.equal(await page.locator("td").first().textContent(),"recycled");
 assert.equal(Object.hasOwn(result.data.rows[0],"ref"),false);
}));

test("a name transferred to a different button cannot transfer its reference",()=>withPage({"/home":
 '<button aria-label="Save">A</button><button aria-label="Delete">B</button>'},async(page,ui)=>{
 const {data}=await ui.observe({view:"target",target:{role:"button",name:"Save"}});
 await page.evaluate(()=>{
  const [a,b]=document.querySelectorAll("button");
  a.ariaLabel="Delete";b.ariaLabel="Save";
  window.pressed=0;document.onclick=()=>window.pressed++;
 });
 assert.equal((await ui.act_ref({revision:data.revision,ref:data.items[0].ref,kind:"click"})).status,"STALE_REFERENCE");
 assert.equal(await page.evaluate(()=>window.pressed),0);
}));

for(const change of ["replace","foreign","redraw"])
test("a loading witness stays with its approved frame: "+change,()=>withPage({
 "/home":'<iframe src="/app"></iframe>',"/app":"Loading", "/loaded":"<h2>Done</h2>"
},async(page,ui)=>{
 await page.route("https://else.invalid/**",route=>route.fulfill({contentType:"text/html",body:"<h2>Done</h2>"}));
 const frame=page.frames()[1],role=frame.getByRole.bind(frame);
 let changed;
 frame.getByRole=(...args)=>{
  if(!changed)changed=page.waitForTimeout(120).then(()=>page.evaluate(change=>{
   const old=document.querySelector("iframe");
   if(change==="replace"){const next=old.cloneNode();next.src="/loaded";old.replaceWith(next);}
   else old.src=change==="foreign"?"https://else.invalid/app":"/loaded";
  },change));
  return role(...args);
 };
 const result=await ui.ready({target:{surface:"page"},frame:[0],witnesses:[{role:"heading",name:"Done"}],wait_ms:1800});
 assert.ok(changed);await changed;
 assert.equal(result.data?.state==="READY",change==="redraw",JSON.stringify(result));
}));

test("a readable frame outside the approved site confirms nothing",()=>withPage({"/home":""},async(page,ui)=>{
 await page.route("https://else.invalid/**",route=>route.fulfill({contentType:"text/html",body:"<h2>Done</h2>"}));
 await page.setContent('<iframe src="https://else.invalid/app"></iframe>');
 const result=await ui.ready({target:{surface:"page"},frame:[0],witnesses:[{role:"heading",name:"Done"}],wait_ms:1000});
 assert.notEqual(result.data?.state,"READY");
 assert.equal(result.data?.witnesses_confirmed??0,0);
}));
