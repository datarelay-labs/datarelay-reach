import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {createServer} from "node:http";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {once} from "node:events";
import {chromium} from "playwright";
import {browserDiagnosticsFor} from "./playwright_semantics.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {extractContent,extractOverview,extractRows} from "./page_extract.mjs";
import {publicSiteMatcher} from "./same_site.mjs";
import {assertStale} from "./stale_assert.mjs";

const origin="https://fixture.invalid";
const document=`<main><h1>Event overview</h1>
<table><thead><tr><th>Severity</th></tr></thead><tbody><tr><td>Info</td></tr></tbody></table>
<button>Duplicate</button><button>Duplicate</button><button hidden>Invisible marker</button>
<input aria-label="Search" value="open alerts">
<label>Alert source <input value="office sensor"></label>
<span id="filter-label">Score range</span><input aria-labelledby="filter-label" value="25 to 50">
<input aria-label="Current open cases" value="open cases">
<a href="https://elsewhere.invalid/?token=fixture">Related details</a></main>`;

const createPageNavigation=(page,origin,verify,options)=>
 createBrowserNavigation(page,origin,verify,{effectGate:createEffectGate(),...options});

test("pinned Chromium provides scoped semantic observations and exact ephemeral references",{timeout:30000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   await context.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:document}));
   const page=await context.newPage(),foreign=await context.newPage();
   let authenticated=true,proofs=0;
   const verify=async()=>{proofs++;return {authenticated};};
   const ui=createPageNavigation(page,origin,verify),other=createPageNavigation(foreign,origin,verify);
   await Promise.all([page.goto(origin+"/home"),foreign.goto(origin+"/home")]);
   const started=performance.now();
   const legacy=await ui.snapshot();
   const legacyMs=performance.now()-started;
   const semanticStart=performance.now();
   const view=await ui.observe({view:"compact"});
   const observeMs=performance.now()-semanticStart;
   assert.equal(view.status,"OK");
   const {revision,items}=view.data;
   assert.ok(items.some(node=>node.role==="heading"&&node.name==="Event overview"));
   assert.ok(items.some(node=>node.role==="columnheader"&&node.name==="Severity"));
   assert.ok(items.some(node=>node.role==="textbox"&&node.name==="Search"&&node.value==="open alerts"));
   assert.ok(items.some(node=>node.role==="textbox"&&node.name==="Alert source"&&node.value==="office sensor"));
   assert.ok(items.some(node=>node.role==="textbox"&&node.name==="Score range"&&node.value==="25 to 50"));
   assert.ok(items.some(node=>node.role==="textbox"&&node.name===undefined&&node.ref&&node.value==="open cases"));
   const json=JSON.stringify(view);
   assert.doesNotMatch(json,/Invisible marker|elsewhere\.invalid|aria-ref|e[0-9]+":/u);
   const search=items.find(item=>item.name==="Search");
   await page.getByRole("textbox",{name:"Search"}).fill("updated alerts");
   assert.equal((await ui.inspect_ref({revision,ref:search.ref})).data.value,"updated alerts");
   assert.ok(Buffer.byteLength(json)<16384);
   const buttons=items.filter(node=>node.role==="button"&&node.name==="Duplicate");
   assert.equal(buttons.length,2);
   assert.notEqual(buttons[0].ref,buttons[1].ref);
   const ref=buttons[0].ref;
   const resolveStart=performance.now();
   const first=await ui.inspect_ref({revision,ref});
   const resolveMs=performance.now()-resolveStart;
   assert.equal(first.status,"OK");
   const second=await ui.inspect_ref({revision,ref:buttons[1].ref});
   assert.equal(second.status,"OK");
   assert.ok(second.data.box.x>first.data.box.x);
   const otherView=await other.observe({view:"interactive"});
   assert.equal(otherView.status,"OK");
   assert.ok(otherView.data.items.every(node=>["button","textbox","link"].includes(node.role)));
   assertStale(await other.inspect_ref({revision,ref}),"superseded");
   await page.getByRole("button",{name:"Duplicate"}).first().evaluate(element=>element.remove());
   assertStale(await ui.inspect_ref({revision,ref}),"element_gone");
   assert.equal((await ui.inspect_ref({revision,ref:buttons[1].ref})).status,"OK");
   await page.goto(origin+"/home");
   assertStale(await ui.inspect_ref({revision,ref:buttons[1].ref}),"document_changed");
   const next=await ui.observe({view:"interactive"});
   assert.equal(next.status,"OK");
   assert.ok(next.data.items[0]?.ref,"main document references are rebuilt after reload");
   await page.locator("main").evaluate(element=>element.insertAdjacentHTML("beforeend",'<iframe srcdoc="<h1>Foreign frame</h1>"></iframe>'));
   // Converted from the reviewed-frame boundary: a frame in the page does not take the main document's references away.
   assert.equal((await ui.inspect_ref({revision:next.data.revision,ref:next.data.items[0].ref})).status,"OK");
   await page.locator("iframe").evaluate(element=>element.remove());
   await page.locator("main").evaluate(element=>element.insertAdjacentHTML("beforeend",'<input type="password" value="reviewed secret">'));
   assert.equal((await ui.inspect_ref({revision:next.data.revision,ref:next.data.items[0].ref})).status,"OK");
   // Converted: a password field is counted and never read, instead of the whole observation being refused.
   const withSecret=await ui.observe({view:"compact"});
   assert.equal(withSecret.status,"OK");
   assert.equal(withSecret.data.credential_fields,1);
   assert.doesNotMatch(JSON.stringify(withSecret),/reviewed secret/u);
   authenticated=false;
   assert.deepEqual(await ui.observe({view:"compact"}),{status:"AUTH_REQUIRED"});
   t.diagnostic(JSON.stringify({legacy_ms:legacyMs,observe_ms:observeMs,resolve_ms:resolveMs,
     legacy_bytes:Buffer.byteLength(JSON.stringify(legacy)),observe_bytes:Buffer.byteLength(json),observed_nodes:items.length,
     fixture_identity_checks:proofs}));
   await context.close();
   assert.equal(browser.contexts().length,0);
 }finally{await browser.close();}
});

test("reference actions use the exact observed element and verify a native UI outcome",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const gate=createEffectGate({adapter:()=>true});
   let effects=0;
   const settled=async count=>{for(let i=0;i<50&&effects<count;i++)await new Promise(resolve=>setTimeout(resolve,20));};
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
     <main><div role="tablist">
       <button role="tab" aria-selected="true">Analysis</button>
       <button role="tab" aria-selected="false">Timeline</button>
       <button role="tab" aria-selected="false">Unknown</button>
     </div><input placeholder="Filter cases" type="search">
     <div role="textbox" contenteditable aria-label="Case note"></div>
     <button onclick="fetch('/fixture-effect',{method:'POST'})">Update cases</button>
     <button onclick="fetch('/fixture-effect',{method:'POST'})">Search</button>
     <button onmouseenter="document.getElementById('local-tools').hidden=false">Case tools</button>
     <nav id="local-tools" role="menu" hidden><button role="menuitem">Open filters</button>
       <button role="menuitemcheckbox" aria-checked="false" onclick="this.setAttribute('aria-checked','true')">Only active</button>
     </nav>
     <div role="tree"><button role="treeitem" aria-expanded="false"
      onkeydown="if(event.key==='ArrowRight')this.setAttribute('aria-expanded','true')">Event categories</button></div>
     <button style="display:block;margin-top:1800px">Far action</button></main>
     <script>document.querySelectorAll("[role=tab]").forEach(tab=>tab.addEventListener("click",()=>{
       window.clicked=tab.textContent;
       if (tab.textContent !== "Analysis") {
         document.querySelector("[aria-selected=true]").setAttribute("aria-selected","false");
         tab.setAttribute("aria-selected","true");
       }
     }))</script>`}));
   await page.route(origin+"/fixture-effect",route=>{
     const request=route.request();
     const allowed=gate.allow({url:new URL(request.url()),method:request.method()});
     if(!allowed)return route.abort("blockedbyclient");
     effects++;
     return route.fulfill({status:204});
   });
   await page.goto(origin+"/cases");
   const verify=async()=>({authenticated:true});
   const ui=createPageNavigation(page,origin,verify,{effectGate:gate});
   let observed=await ui.observe({view:"interactive"});
   const get=(name,kind="select")=>({kind,revision:observed.data.revision,
     ref:observed.data.items.find(item=>item.name===name)?.ref});
   const timeline=get("Timeline");
   const unknown=get("Unknown");
   assert.equal((await ui.act_ref({...unknown,kind:"wait"})).data.outcome,"VISIBLE_STABLE");
   assert.equal((await ui.act_ref(unknown)).data.outcome,"TAB_SELECTED");
   assert.equal(await page.getByRole("tab",{name:"Unknown"}).getAttribute("aria-selected"),"true");
   // Converted from the effect boundary: the Universal Browser dispatches the click and the application receives its request.
   const sent=await ui.act_ref(get("Update cases","click"));
   assert.equal(sent.status,"OK");
   assert.equal(sent.data.outcome,"DISPATCHED");
   await settled(1);
   assert.equal(effects,1);
   const button=page.getByRole("tab",{name:"Timeline",exact:true});
   await button.evaluate(element=>{element.disabled=true;});
   const refused=await ui.act_ref(timeline);
   assert.equal(refused.status,"ELEMENT_NOT_ACTIONABLE");
   assert.equal(refused.data.reason,"disabled");
   await button.evaluate(element=>{element.disabled=false;element.after(element.cloneNode(true));});
   assert.equal((await ui.act_ref(timeline)).data.outcome,"TAB_SELECTED");
   assert.equal(await page.getByRole("tab",{name:"Timeline",exact:true}).last().getAttribute("aria-selected"),"false");
   await page.getByRole("tab",{name:"Timeline",exact:true}).last().evaluate(element=>element.remove());
   assert.equal(await button.getAttribute("aria-selected"),"true");
   assert.equal((await ui.act_ref(timeline)).data.outcome,"ALREADY_SELECTED");
   assert.equal((await ui.act_ref(get("Analysis"))).status,"OUTCOME_UNVERIFIED");
   await button.evaluate(element=>element.replaceWith(element.cloneNode(true)));
   assertStale(await ui.act_ref(timeline),"element_gone");

   await page.goto(origin+"/cases");
   observed=await ui.observe({view:"interactive"});
   const field=observed.data.items.find(item=>item.role==="searchbox");
   assert.equal((await ui.act_ref({revision:observed.data.revision,ref:field.ref,kind:"fill",text:"example query"})).data.outcome,"VALUE_CONFIRMED");
   assert.equal(await page.getByPlaceholder("Filter cases").inputValue(),"example query");
   const note=get("Case note","fill");
   const edited=await ui.act_ref({...note,text:"fixture note value"});
   assert.equal(edited.data.outcome,"VALUE_CONFIRMED");
   assert.equal(await page.getByRole("textbox",{name:"Case note"}).textContent(),"fixture note value");
   assert.equal((await ui.observe({view:"compact"})).data.items.find(item=>item.name==="Case note")?.value,"fixture note value");
   observed=await ui.observe({view:"interactive"});
   assert.equal((await ui.act_ref(get("Case tools","hover"))).data.outcome,"DISPATCHED");
   assert.equal(await page.getByRole("menuitem",{name:"Open filters"}).isVisible(),true);
   observed=await ui.observe({view:"interactive"});
   const selected=await ui.act_ref({...get("Only active","check"),checked:true});
   assert.equal(selected.data.outcome,"STATE_CONFIRMED");
   const expanded=await ui.act_ref({...get("Event categories","press"),key:"ArrowRight"});
   assert.equal(expanded.data.outcome,"DISPATCHED");
   const afterMenu=await ui.observe({view:"interactive"});
   assert.ok(afterMenu.data.items.some(item=>item.role==="menuitemcheckbox"&&item.name==="Only active"&&item.checked===true));
   assert.ok(afterMenu.data.items.some(item=>item.role==="treeitem"&&item.name==="Event categories"&&item.expanded===true));
   observed=afterMenu;
   assert.ok((await page.getByRole("button",{name:"Far action"}).boundingBox()).y>720);
   assert.equal((await ui.act_ref(get("Far action","scroll"))).data.outcome,"IN_VIEW");
   assert.ok((await page.getByRole("button",{name:"Far action"}).boundingBox()).y<720);
   await page.goto(origin+"/home");
   // Converted from the product control shortcut: the same button is reached through its own observed reference.
   observed=await ui.observe({view:"interactive"});
   const shortcut=await ui.act_ref(get("Search","click"));
   assert.equal(shortcut.status,"OK");
   await settled(2);
   assert.equal(effects,2);
 }finally{await browser.close();}
});

test("render readiness requires exact visible evidence on the same page",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
     <main aria-busy="true"><h1>Case overview</h1>
     <button role="tab" aria-selected="false">Timeline</button>
     <section id="results"></section></main>`}));
   await page.goto(origin+"/cases/case-detail/case-1");
   let allowed=true;
   const ui=createPageNavigation(page,origin,async()=>({authenticated:allowed}));
   const target={surface:"page"};
   const heading={role:"heading",name:"Case overview"};
   const timeline={role:"tab",name:"Timeline",selected:true};
   const check=(witnesses,wait_ms=0)=>ui.ready({target,witnesses,wait_ms});
   const busy=await check([heading]);
   assert.equal(busy.data.state,"PARTIAL","a busy region keeps the page from being ready");
   assert.equal(busy.data.busy_regions.length,1);
   assert.deepEqual(await ui.ready({target:{surface:"page",path:"/cases/case-detail/case-2"},witnesses:[heading],wait_ms:0}),{status:"SURFACE_NOT_OBSERVED",data:{reason:"target_mismatch",
     progress:{screen:"unknown",data:"unknown",next:"this is not the page that was asked for: observe it and see where it is"}}});
   await page.locator("main").evaluate(node=>{
     setTimeout(()=>{
       node.querySelector("[role=tab]").setAttribute("aria-selected","true");
       node.removeAttribute("aria-busy");
     },60);
   });
   const state=await check([heading,timeline],1500);
   assert.equal(state.status,"OK");
   assert.deepEqual([state.data.surface,state.data.state,state.data.witnesses_confirmed,state.data.witnesses_required],
     ["page","READY",2,2]);
   assert.equal((await check([{role:"heading",name:"Unobserved case"}])).data.state,"PARTIAL");
   await page.locator("h1").evaluate(node=>node.after(node.cloneNode(true)));
   assert.equal((await check([heading])).data.state,"PARTIAL");
   await page.locator("main").evaluate(node=>node.insertAdjacentHTML("beforeend",'<input type="password">'));
   // Converted: a password field is a credential field the page reports, not a reason to refuse the read.
   assert.equal((await check([heading])).status,"OK");
   allowed=false;
   assert.deepEqual(await check([heading]),{status:"AUTH_REQUIRED"});
 }finally{await browser.close();}
});

test("readiness counts a witness only in the main document, never inside a frame that was not named",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.route(origin+"/**",route=>{
     const path=new URL(route.request().url()).pathname;
     const body=path==="/fixture-frame"?'<section aria-busy="true"><h2>Equipment loaded</h2></section>':
       '<main><h1>Dashboard</h1><iframe src="/fixture-frame"></iframe></main>';
     return route.fulfill({contentType:"text/html",body});
   });
   await page.goto(origin+"/home");
   const ui=createPageNavigation(page,origin,async()=>({authenticated:true}));
   const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Equipment loaded"}],wait_ms:0};
   const inFrame=await ui.ready(input);
   assert.equal(inFrame.status,"OK");
   assert.equal(inFrame.data.state,"PARTIAL","a witness that exists only in a frame is not confirmed");
   assert.equal(inFrame.data.witnesses_confirmed,0);
   await page.locator("main").evaluate(node=>{
     const heading=document.createElement("h2");
     heading.textContent="Equipment loaded";
     node.append(heading);
   });
   assert.equal((await ui.ready({...input,wait_ms:1500})).data.state,"READY","the main document witness is confirmed whatever a frame holds");
 }finally{await browser.close();}
});

test("semantic deltas are smaller and valid only for the preceding scoped revision",{timeout:30000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:document}));
   await page.goto(origin+"/home");
   const ui=createPageNavigation(page,origin,async()=>({authenticated:true}));
   const {data:before}=await ui.observe({view:"compact"});
   const originalRef=before.items.find(item=>item.name==="Duplicate").ref;
   const heading=page.getByRole("heading",{name:"Event overview"});
   await heading.evaluate(element=>{element.textContent="Updated overview";});
   const {data:change}=await ui.observe({view:"compact",since:before.revision});
   assert.equal(change.format,"delta");
   assert.equal(change.base_revision,before.revision);
   assert.ok(change.items.some(item=>item.name==="Updated overview"));
   const items=[...before.items];
   items.splice(change.start,change.delete_count,...change.items);
   assert.ok(items.some(item=>item.ref===originalRef));
   assert.ok(!items.some(item=>item.name==="Event overview"));
   assert.equal((await ui.inspect_ref({revision:change.revision,ref:originalRef})).status,"OK");
   assertStale(await ui.inspect_ref({revision:before.revision,ref:originalRef}),"superseded");
   const unchanged=(await ui.observe({view:"compact",since:change.revision})).data;
   assert.deepEqual([unchanged.format,unchanged.delete_count,unchanged.items],["delta",0,[]]);
   await page.reload();
   const full=(await ui.observe({view:"compact",since:unchanged.revision})).data;
   assert.equal(full.format,"full");
   assert.doesNotMatch(JSON.stringify(full),new RegExp(originalRef));
   t.diagnostic(JSON.stringify({full_bytes:Buffer.byteLength(JSON.stringify(before)),
     delta_bytes:Buffer.byteLength(JSON.stringify(change)),unchanged_bytes:Buffer.byteLength(JSON.stringify(unchanged))}));
 }finally{await browser.close();}
});

test("typed browser batches preflight all steps, keep one browser reservation and stop on failed evidence",{timeout:30000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:document}));
   await page.goto(origin+"/home");
   let checks=0,authorized=true;
   const verify=async()=>{checks++;return {authenticated:authorized};};
   const ui=createPageNavigation(page,origin,verify);
   const target={surface:"page",path:"/cases/case-detail/case-1"};
   const navigate={op:"navigate",args:target};
   const ready={op:"ready",args:{target,wait_ms:1500,witnesses:[{role:"heading",name:"Event overview"}]},expect:target};
   const observe={op:"observe",args:{view:"compact"}};
   const invalid=await ui.batch({steps:[navigate,{op:"evaluate",args:{script:"throw true"}}]});
   assert.deepEqual(invalid,{status:"INVALID_INPUT"});
   assert.equal(page.url(),origin+"/home");
   assert.equal(checks,0);

   const start=performance.now();
   const complete=await ui.batch({steps:[navigate,ready,observe]});
   const batchMs=performance.now()-start;
   assert.equal(complete.status,"OK");
   assert.equal(complete.data.complete,true,JSON.stringify(complete));
   assert.equal(complete.data.results[1].data.state,"READY");
   assert.ok(complete.data.results[2].data.items.length);
   assert.equal(checks,6);
   const standalone=performance.now();
   await ui.navigate(target);
   await ui.ready(ready.args);
   await ui.observe(observe.args);
   t.diagnostic(JSON.stringify({batch_calls:1,single_calls:3,batch_ms:batchMs,single_ms:performance.now()-standalone}));

   const precondition=await ui.batch({steps:[{...observe,expect:{...target,path:"/cases/case-detail/other"}},{op:"navigate",args:{surface:"page",path:"/dashboards"}}]});
   assert.deepEqual([precondition.data.complete,precondition.data.stopped_at,precondition.data.stop_reason],[false,0,"PRECONDITION_FAILED"]);
   assert.ok(page.url().endsWith("/case-1"));
   const waiting=ui.batch({steps:[{...ready,args:{...ready.args,wait_ms:200,witnesses:[{role:"heading",name:"Missing"}]}},
     {op:"navigate",args:{surface:"page",path:"/dashboards"}}]});
   // A read during a batch waits for it (bounded by the operation timeout) instead of failing at once.
   const during=ui.snapshot();
   const partial=await waiting;
   assert.equal((await during).status,"OK");
   assert.deepEqual([partial.data.complete,partial.data.stopped_at,partial.data.stop_reason],[false,0,"PARTIAL"]);
   assert.ok(page.url().endsWith("/case-1"));
   authorized=false;
   assert.deepEqual(await ui.batch({steps:[observe]}),{status:"AUTH_REQUIRED"});
 }finally{await browser.close();}
});

test("dynamic link refs reach only the originally observed destination inside the approved origin",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 const requests=[];
 const source=`<!doctype html><main>
   <a href="/cases/case-detail/case-1" onclick="fetch('/unreviewed-click')">Open Case</a>
   <a href="/cases/case-detail/redirected">Redirected Case</a>
   <a href="/cases/case-detail/case-filter">Redirected Filter</a>
   <a href="https://foreign.invalid/cases">Foreign Cases</a>
   <a href="/alerts?unreviewed=value">Alter Filter</a>
   <a href="/api/cases">API Link</a>
   </main>`;
 const {key,cert}=await createRelayCertificate();
 const server=https.createServer({key,cert},(req,res)=>{
   if(req.url==="/favicon.ico")return res.writeHead(404).end();
   requests.push([req.method,req.url]);
   if(req.url==="/cases/case-detail/redirected")return res.writeHead(302,{location:"/cases/case-detail/different"}).end();
   if(req.url==="/cases/case-detail/case-filter")return res.writeHead(302,{location:"/cases/case-detail/case-filter?unreviewed=value"}).end();
   return res.writeHead(200,{"content-type":"text/html"}).end(req.url==="/home"?source:"<main>Fixture case</main>");
 }).listen(0,"127.0.0.1");
 try{
   await once(server,"listening");
   const origin="https://127.0.0.1:"+server.address().port;
   const context=await browser.newContext({ignoreHTTPSErrors:true,serviceWorkers:"block"});
   const page=await context.newPage();
   await page.goto(origin+"/home");
   const ui=createPageNavigation(page,origin,async()=>({authenticated:true}));
   let observed=(await ui.observe({view:"interactive"})).data;
   const open=name=>ui.act_ref({kind:"open",revision:observed.revision,ref:observed.items.find(item=>item.name===name).ref});
   // A link to another origin is refused before any request; links inside the approved origin are the Universal Browser's own pages.
   assert.deepEqual(await open("Foreign Cases"),{status:"INVALID_INPUT"});
   assert.deepEqual(requests,[["GET","/home"]]);
   const caseLink=page.getByRole("link",{name:"Open Case"});
   await caseLink.evaluate(node=>node.setAttribute("aria-disabled","true"));
   assert.deepEqual(await open("Open Case"),{status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"disabled"}});
   await caseLink.evaluate(node=>node.removeAttribute("aria-disabled"));
   await caseLink.evaluate(node=>node.setAttribute("href","/cases/case-detail/case-2"));
   assertStale(await open("Open Case"),"element_changed");
   assert.deepEqual(requests,[["GET","/home"]]);
   await caseLink.evaluate(node=>node.setAttribute("href","/cases/case-detail/case-1"));
   observed=(await ui.observe({view:"interactive"})).data;
   const opened=await open("Open Case");
   assert.equal(opened.status,"OK",JSON.stringify(opened));
   assert.equal(page.url(),origin+"/cases/case-detail/case-1");
   assert.deepEqual(requests.slice(0,2),[["GET","/home"],["GET","/cases/case-detail/case-1"]]);
   // A link opens exactly the address it was observed with: a redirect away from it is reported as not the observed
   // destination, with the address the application sent the page to. (Registered and public sessions also restore the page; see UB02.)
   await page.goto(origin+"/home");
   observed=(await ui.observe({view:"interactive"})).data;
   const redirectedCase=await open("Redirected Case");
   assert.equal(redirectedCase.status,"SURFACE_NOT_OBSERVED");
   assert.equal(redirectedCase.data?.url_after,origin+"/cases/case-detail/different");
   await page.goto(origin+"/home");
   observed=(await ui.observe({view:"interactive"})).data;
   const redirectedFilter=await open("Redirected Filter");
   assert.equal(redirectedFilter.status,"SURFACE_NOT_OBSERVED");
   assert.equal(redirectedFilter.data?.url_after,origin+"/cases/case-detail/case-filter?unreviewed=value");
   assert.deepEqual(requests.filter(([,path])=>path.includes("redirected")||path.includes("different")||path.includes("case-filter")),[
    ["GET","/cases/case-detail/redirected"],["GET","/cases/case-detail/different"],
    ["GET","/cases/case-detail/case-filter"],["GET","/cases/case-detail/case-filter?unreviewed=value"]
   ]);
   // The same-origin API path and a query-bearing link are reached like any other page of the application.
   await page.goto(origin+"/home");
   observed=(await ui.observe({view:"interactive"})).data;
   assert.equal((await open("Alter Filter")).status,"OK");
   assert.equal(page.url(),origin+"/alerts?unreviewed=value");
   assert.ok(requests.every(([method])=>method==="GET"),"opening a link only ever issues GET requests");
   assert.ok(requests.every(([,path])=>!path.includes("foreign")),"nothing was requested from another origin");
 }finally{
   await browser.close();
   server.closeAllConnections();
   await new Promise(resolve=>server.close(resolve));
 }
});

test("a Universal Browser SPA action stays on the page the application moved to, without redispatch, reload or extra requests",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage(),gate=createEffectGate();
   let homeHits=0,unreviewedHits=0,effects=0;
   await page.route(origin+"/**",route=>{
     const path=new URL(route.request().url()).pathname;
     if(path!=="/home"){unreviewedHits++;return route.abort();}
     homeHits++;
     return route.fulfill({contentType:"text/html",body:`<h1>Dashboard</h1>
       <button onclick="history.pushState(null,'','/unknown-page')">Open new page</button>
       <button onclick="document.querySelector('h1').textContent='New view'">Local view</button>`});
   });
   await page.goto(origin+"/home");
   await page.exposeFunction("fixtureClick",()=>{effects++;});
   await page.getByRole("button",{name:"Open new page"}).evaluate(node=>{
     node.addEventListener("click",()=>window.fixtureClick());
   });
   const ui=createPageNavigation(page,origin,async()=>({authenticated:true}),{effectGate:gate});
   const view=await ui.observe({view:"interactive"});
   const ref=view.data.items.find(item=>item.name==="Open new page").ref;
   const result=await ui.act_ref({kind:"click",revision:view.data.revision,ref});
   assert.equal(result.status,"OK");
   assert.equal(page.url(),origin+"/unknown-page","the page is where the application moved it; nothing is rolled back");
   assert.equal(homeHits,1,"the document was not fetched again");
   assert.equal(unreviewedHits,0);
   assert.equal(effects,1,"the control was dispatched once and not replayed");
   assert.equal((await ui.act_ref({kind:"click",revision:view.data.revision,ref})).status,"STALE_REFERENCE");
   const fresh=await ui.observe({view:"interactive"});
   const local=fresh.data.items.find(item=>item.name==="Local view").ref;
   assert.equal((await ui.act_ref({kind:"click",revision:fresh.data.revision,ref:local})).status,"OK");
   assert.equal(await page.getByRole("heading").textContent(),"New view");
   assert.equal(homeHits,1,"a local interaction was not reloaded");
 }finally{await browser.close();}
});

test("T05 mixed credential canaries stay out of semantics, inspection, extraction and diagnostics",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const logs=[];
   page.on("console",message=>logs.push(message.text()));
   page.on("pageerror",error=>logs.push(error.message));
   const canaries=["main-canary-A","frame-canary-B","open-canary-C","closed-canary-D","credential-label-E"];
   const input=(value,attributes='type="password"')=>`<input ${attributes} value="${value}" aria-label="${canaries[4]}">`;
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:route.request().url().endsWith("/pane")?
     `<!doctype html><main>${input(canaries[1],'autocomplete="one-time-code" id="code"')}<button aria-labelledby="code">Frame action</button></main>`:
     `<!doctype html><main><h1>Account settings</h1>
       <button onclick="this.textContent='Refreshed'">Refresh</button>
       <input aria-label="Filter" value="ordinary filter value">
       <a href="#details">Details</a><button>Show history</button><h2 id="details">Report details</h2>
       <section aria-label="Settings table"><table><tr><th>Setting</th></tr><tr><td>Enabled <form>${input(canaries[0],'type="password" aria-busy="true"')}</form></td></tr></table></section>
       <div id="opened"></div><div id="closed"></div><iframe src="/pane"></iframe>
       <script>
         document.querySelector('#opened').attachShadow({mode:'open'}).innerHTML=${JSON.stringify(input(canaries[2]))};
         document.querySelector('#closed').attachShadow({mode:'closed'}).innerHTML=${JSON.stringify(input(canaries[3]))};
       </script></main>`}));
   await page.goto(origin+"/settings");
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
     {effectGate:createEffectGate()});
   const output=[];
   for(const view of ["compact","interactive"]){
     const observed=await ui.observe({view});
     output.push(observed);
     assert.equal(observed.status,"OK");
     const {revision,items,credential_fields}=observed.data;
     assert.equal(credential_fields,3);
     const fields=items.filter(item=>item.credential);
     assert.equal(fields.length,3);
     assert.ok(fields.some(item=>item.frame?.[0]===0));
     for(const item of fields){
       assert.equal(item.role,"textbox");
       assert.ok(item.box.width>0);
       assert.ok(Object.keys(item).every(key=>["role","credential","box","frame"].includes(key)));
     }
     if(view==="compact"){
       const region=items.find(item=>item.role==="region"&&item.ref);
       assert.ok(region?.ref);
       const scoped=await ui.observe({view:"region",ref:region.ref,revision});
       output.push(scoped);
       assert.equal(scoped.status,"OK");
       assert.match(scoped.data.text,/Enabled/u);
       assert.doesNotMatch(scoped.data.text,/Account settings|Report details/u);
     }
     const textbox=items.find(item=>item.name==="Filter");
     assert.equal(textbox.value,"ordinary filter value");
     assert.equal(Object.hasOwn(textbox,"text"),false,"ordinary values come only from the control reader");
     assert.ok(items.some(item=>item.role==="link"&&item.name==="Details"&&item.ref));
     for(const item of items.filter(item=>item.ref))
       output.push(await ui.inspect_ref({revision,ref:item.ref}));
   }
   const observed=await ui.observe({view:"interactive"});
   const refresh=observed.data.items.find(item=>item.name==="Refresh");
   const action=await ui.act_ref({kind:"click",revision:observed.data.revision,ref:refresh.ref});
   output.push(action);
   assert.equal(action.status,"OK");
   assert.equal(await page.getByRole("button",{name:"Refreshed"}).count(),1);
   const overview=await ui.observe({view:"overview"});
   const content=await ui.observe({view:"content"});
   const rows=await ui.observe({view:"rows"});
   output.push(overview,content,rows);
   assert.equal(overview.status,"OK");
   assert.equal(overview.data.counts.credential_fields,3);
   assert.equal(content.status,"OK");
   assert.match(content.data.text,/Report details/u);
   assert.equal(rows.status,"OK");
   assert.equal(rows.data.rows[0].cells[0],"Enabled");
   for(const frame of page.frames()){
     output.push(await extractOverview(frame),await extractContent(frame),await extractRows(frame));
   }
   assert.equal(output.some(result=>result?.text?.includes("Report details")),true);
   const ready=await ui.ready({target:{surface:"page"},witnesses:[{role:"button",name:"Refreshed"}],wait_ms:1500});
   output.push(ready);
   assert.equal(ready.data?.state,"READY",JSON.stringify(ready));
   const filter=observed.data.items.find(item=>item.name==="Filter");
   const filled=await ui.act_ref({kind:"fill",revision:observed.data.revision,ref:filter.ref,text:"updated filter"});
   output.push(filled);
   assert.equal(filled.status,"OK");
   assert.equal(await page.getByRole("textbox",{name:"Filter"}).inputValue(),"updated filter");
   const link=observed.data.items.find(item=>item.name==="Details");
   const opened=await ui.act_ref({kind:"open",revision:observed.data.revision,ref:link.ref});
   output.push(opened);
   assert.equal(opened.status,"OK");
   assert.equal(new URL(page.url()).hash,"#details");
   const serialized=JSON.stringify({output,logs});
   for(const canary of canaries)assert.equal(serialized.includes(canary),false);
 }finally{await browser.close();}
});

test("T05 clickable generics and icon controls remain discoverable with stable ordering",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const pointers=`<div style="cursor:pointer;width:140px" onclick="document.querySelector('output').textContent='Pointer clicked'">Open pointer</div>
     <div style="cursor:pointer;width:55px">Small target</div>`;
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     `<!doctype html><main>${pointers}<output></output>
       <button onclick="this.dataset.clicked='yes'"><svg width="18" height="18" aria-hidden="true"><title>Refresh icon</title>
       <path d="M0 0L18 18"></path></svg></button>
       <button title="Title icon"><svg aria-hidden="true" width="18" height="18"></svg></button>
       <button aria-label="ARIA icon"><svg aria-hidden="true" width="18" height="18"></svg></button></main>`}));
   await page.goto(origin);
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
     {resolveMode:"fast",effectGate:createEffectGate()});
   const first=await ui.observe({view:"interactive"}),second=await ui.observe({view:"interactive"});
   assert.equal(first.status,"OK");
   assert.equal(second.status,"OK");
   const order=result=>result.data.items.map(({ref,...item})=>item);
   assert.deepEqual(order(first),order(second));
   const pointersFound=second.data.items.filter(item=>item.clickable);
   assert.deepEqual(pointersFound.map(item=>item.text),["Small target","Open pointer"]);
   assert.ok(pointersFound.every(item=>item.role==="generic"&&item.ref&&item.box.width>0));
   const icon=second.data.items.find(item=>item.label_hint==="Refresh icon");
   assert.ok(icon?.ref&&icon.role==="button"&&icon.name===undefined);
   for(const label of ["Title icon","ARIA icon"])
     assert.ok(second.data.items.some(item=>(item.name===label||item.label_hint===label)&&item.ref));
   const pointer={revision:second.data.revision,ref:pointersFound[1].ref};
   assert.equal((await ui.act_ref({...pointer,kind:"wait"})).status,"INVALID_INPUT");
   assert.equal((await ui.act_ref({...pointer,kind:"hover"})).status,"OK");
   assert.equal((await ui.act_ref({...pointer,kind:"click"})).status,"OK");
   assert.equal(await page.locator("output").textContent(),"Pointer clicked");
   assert.equal((await ui.act_ref({revision:second.data.revision,ref:icon.ref,kind:"click"})).status,"OK");
   assert.equal(await page.locator("button").first().getAttribute("data-clicked"),"yes");
   await page.locator("main").evaluate(node=>{
     node.innerHTML='<div style="cursor:pointer">'.repeat(200)+"Deep pointer"+"</div>".repeat(200);
   });
   const dense=await ui.observe({view:"interactive"});
   assert.equal(dense.status,"OK");
   assert.ok(dense.data.items.length<=160);
   assert.equal(dense.data.truncated,true);
 }finally{await browser.close();}
});

test("T05 universal frame refs bind same-origin, cross-origin and nested controls to the epoch",{timeout:30000},async t=>{
 async function serve(handler){
   const server=createServer((req,res)=>{
     res.setHeader("Content-Type","text/html");
     res.end(handler(req));
   }).listen(0,"127.0.0.1");
   t.after(()=>new Promise(resolve=>server.close(resolve)));
   await once(server,"listening");
   return "http://127.0.0.1:"+server.address().port;
 }
 const foreign=await serve(request=>request.url==="/nested"?
   '<button onclick="this.dataset.clicked=1">Nested control</button>':
   '<button onclick="this.dataset.clicked=1">Cross-origin control</button><iframe src="/nested"></iframe>');
 const site=await serve(request=>request.url==="/pane"?
   '<button onclick="this.dataset.clicked=1">Same-origin control</button>':
   `<iframe src="/pane"></iframe><iframe src="${foreign}"></iframe>`);
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.goto(site);
   const ui=createBrowserNavigation(page,site,async()=>({authenticated:true}),
     {resolveMode:"fast",effectGate:createEffectGate(),captureAllowed:()=>true,artifacts:{}});
   const first=await ui.observe({view:"interactive"});
   assert.equal(first.status,"OK");
   for(const [name,path] of [["Same-origin control",[0]],["Cross-origin control",[1]],["Nested control",[1,0]]]){
     const button=first.data.items.find(item=>item.name===name);
     assert.deepEqual(button?.frame,path);
     assert.ok(button.ref);
     assert.equal((await ui.act_ref({kind:"click",revision:first.data.revision,ref:button.ref})).status,"OK");
     let frame=page.mainFrame();
     for(const index of path)frame=frame.childFrames()[index];
     assert.equal(await frame.getByRole("button",{name}).getAttribute("data-clicked"),"1");
   }
   const old=first.data.items.find(item=>item.frame?.[0]===1).ref;
   await page.reload();
   const next=await ui.observe({view:"interactive"});
   assert.equal(next.status,"OK");
   assertStale(await ui.inspect_ref({revision:next.data.revision,ref:old}),"unknown_reference");
   assertStale(await ui.inspect_ref({revision:first.data.revision,ref:next.data.items[0].ref}),"superseded");
   const child=page.mainFrame().childFrames()[1],locate=child.locator;
   child.locator=()=>{throw new Error("fixture canary unavailable");};
   try{
     // An unreadable frame is left out of what is read; the rest of the page stays observable.
     for(const view of ["interactive","overview","content","rows"]){
       const result=await ui.observe({view});
       // The page has no table, so rows legitimately finds nothing; what matters is that the unreadable frame never refuses the page.
       assert.equal(result.status,view==="rows"?"NOT_FOUND":"OK",view+" "+JSON.stringify(result));
       if(view==="interactive")assert.equal(result.data.items.some(item=>item.frame?.[0]===1),false,"nothing is projected from the unreadable frame");
     }
   }finally{child.locator=locate;}
 }finally{await browser.close();}
});

test("T05 a credential inside an unreadable frame is never read, projected or reachable while the page stays observable",{timeout:30000},async t=>{
 const canary="CANARY-7731-secret";
 const pane=createServer((req,res)=>{
   res.setHeader("Content-Type","text/html");
   res.end(req.url==="/vault"?
     `<input type="password" value="${canary}" style="width:300px;height:60px"><input type="text" value="${canary}-text" style="width:300px;height:60px">`:
     `<main><button>Main control</button><iframe src="/vault" style="width:400px;height:200px"></iframe></main>`);
 }).listen(0,"127.0.0.1");
 t.after(()=>new Promise(resolve=>pane.close(resolve)));
 await once(pane,"listening");
 const site="http://127.0.0.1:"+pane.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.goto(site);
   const ui=createBrowserNavigation(page,site,async()=>({authenticated:true}),
     {resolveMode:"fast",effectGate:createEffectGate(),captureAllowed:()=>true,artifacts:{}});
   const child=page.mainFrame().childFrames()[0],locate=child.locator;
   child.locator=()=>{throw new Error("fixture canary unavailable");};
   try{
     const seen=[];
     for(const view of ["interactive","overview","content","rows"]){
       const result=await ui.observe({view});
       assert.notEqual(result.status,"FORBIDDEN",view+" is not refused because one frame is unreadable");
       seen.push(JSON.stringify(result));
     }
     const snapshot=await ui.snapshot();
     seen.push(JSON.stringify(snapshot));
     const interactive=await ui.observe({view:"interactive"});
     assert.equal(interactive.status,"OK");
     assert.ok(interactive.data.items.some(item=>item.name==="Main control"&&item.ref),"the ordinary main control stays usable");
     assert.equal(seen.some(text=>text.includes(canary)),false,"the credential value never appears in any view");
     // A pointer into the unreadable frame is not allowed to act on a field that was never proven safe.
     const box=await page.locator("iframe").boundingBox();
     const point=await ui.act_point({revision:interactive.data.revision,kind:"click",x:Math.round(box.x+40),y:Math.round(box.y+30)});
     seen.push(JSON.stringify(point));
     assert.notEqual(point.status,"OK","act_point into an unproven frame is refused");
     assert.equal(JSON.stringify(point).includes(canary),false);
   }finally{child.locator=locate;}
 }finally{await browser.close();}
});

test("T05 adaptive document and region text page across revision-checked offsets",{timeout:30000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const paragraphs=Array.from({length:310},(_,index)=>`<p>Paragraph ${index} ${"x".repeat(130)}</p>`).join("");
   const links=Array.from({length:201},(_,index)=>`<a href="/guide/${index}">Guide ${index}</a>`).join(" ");
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     '<!doctype html><title>Installation guide</title><main><h1>Manual</h1>'+
     '<section aria-label="Appendix">'+paragraphs+'</section><p>Outside the appendix</p></main>'}));
   await page.goto(origin+"/manual?ignored=1#fragment");
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
     {effectGate:createEffectGate()});
   const overview=(await ui.observe({view:"overview"})).data;
   assert.equal(overview.title,"Installation guide");
   assert.equal(overview.origin,origin);
   assert.equal(overview.path,"/manual");
   assert.match(overview.document_epoch,/^[a-f0-9-]{36}$/u);
   const compact=(await ui.observe({view:"compact"})).data;
   const appendix=compact.items.find(item=>item.role==="region"&&item.name==="Appendix");
   assert.ok(appendix?.ref);
   t.diagnostic(JSON.stringify({dom_nodes:compact.counts.dom_nodes,snapshot_ms:compact.snapshot_ms}));
   // Make the page dense after issuing the reference. Region reads only that subtree.
   await page.locator("main").evaluate(node=>node.insertAdjacentHTML("beforeend","<span></span>".repeat(6000)));
   const region=await ui.observe({view:"region",ref:appendix.ref,revision:compact.revision});
   assert.equal(region.status,"OK");
   assert.equal(region.data.truncated,true);
   assert.equal(region.data.next_offset,20000);
   const readRemaining=async (first,links)=>{
     let page=first,joined=first.text;
     while(page.next_offset!==null){
       const next=await ui.observe({view:"content",revision:first.revision,offset:page.next_offset,links});
       assert.equal(next.status,"OK");
       page=next.data;
       assert.equal(page.revision,first.revision);
       assert.equal(Object.hasOwn(page,"links"),false);
       assert.equal(Object.hasOwn(page,"links_truncated"),false);
       joined+=page.text;
     }
     assert.equal(page.complete,true);
     assert.equal(page.truncated,false);
     assert.equal(joined.length,first.total_chars);
     return joined;
   };
   const scoped=await readRemaining(region.data,true);
   assert.match(scoped,/Paragraph 309/u);
   assert.doesNotMatch(scoped,/Outside the appendix|Manual/u);
   await page.locator("main").evaluate((node,links)=>node.insertAdjacentHTML("beforeend",links),links);
   const on=(await ui.observe({view:"content",links:true})).data;
   assert.equal(on.links.length,200);
   assert.equal(on.links_truncated,true);
   const onText=await readRemaining(on,false);
   const first=(await ui.observe({view:"content",links:false})).data;
   assert.equal(Object.hasOwn(first,"links"),false);
   assert.equal(Object.hasOwn(first,"links_truncated"),false);
   for(const key of ["text","total_chars","offset","next_offset","complete"])assert.equal(first[key],on[key],key);
   assert.equal(first.truncated,true);
   assert.equal(first.next_offset,20000);
   const offText=await readRemaining(first,true);
   assert.equal(offText,onText);
   assert.match(offText,/Outside the appendix/u);
   await page.locator("h1").evaluate(node=>node.textContent="Edited");
   assert.deepEqual(await ui.observe({view:"content",revision:first.revision,offset:first.next_offset}),
     {status:"STALE_REFERENCE",data:{reason:"observation_changed"}});
   await page.reload();
   assert.deepEqual(await ui.observe({view:"region",ref:appendix.ref,revision:compact.revision}),{status:"STALE_REFERENCE",data:{reason:"observation_changed"}});
   assert.notEqual((await ui.observe({view:"overview"})).data.document_epoch,overview.document_epoch);
 }finally{await browser.close();}
});

test("UB01 interactive cursor pages preserve refs across the revision",{timeout:90000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     "<!doctype html><style>main{display:grid;grid-template-columns:repeat(20,1fr)}button{font-size:10px}</style><main>"+
     Array.from({length:240},(_,index)=>`<div role="group" aria-label="Group ${index}"><button>Button ${index}</button></div>`).join("")+"</main>"}));
   await page.goto(origin+"/controls");
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
     {effectGate:createEffectGate(),snapshotBudgetMs:30000});
   const first=(await ui.observe({view:"interactive"})).data;
   assert.equal(first.truncated,true);
   assert.ok(first.next_cursor);
   let current=first;
   const checkPage=page=>{
     assert.equal(page.truncated,Boolean(page.next_cursor));
     assert.ok(page.items.length>0&&page.items.length<=160);
     assert.ok(Buffer.byteLength(JSON.stringify(page))<=16384);
   };
   checkPage(first);
   const seen=[...first.items];
   while(current.next_cursor){
     current=(await ui.observe({view:"interactive",cursor:current.next_cursor})).data;
     assert.equal(current.revision,first.revision);
     checkPage(current);
     seen.push(...current.items);
   }
   assert.deepEqual(seen.map(item=>item.name),Array.from({length:240},(_,i)=>"Button "+i));
   assert.equal(current.truncated,false);
   for(const item of [seen.at(0),seen.at(-1)]){
     const inspected=await ui.inspect_ref({revision:first.revision,ref:item.ref});
     assert.equal(inspected.status,"OK");
     assert.equal(inspected.data.name,item.name);
   }
 }finally{await browser.close();}
});

test("T05 E-RESOLVE fast resolves first, middle and last controls in a 3000-row table",{timeout:60000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const targets=[0,1499,2999];
   // The AI snapshot still lists aria-hidden rows, so filler rows are display:none: they count as DOM nodes
   // (dense page) but stay out of the bounded AX projection that must contain all three action rows.
   const rows=Array.from({length:3000},(_,index)=>targets.includes(index)?
     `<tr><td><button onclick="this.dataset.clicked='yes'">Open sensor ${index}</button></td></tr>`:
     `<tr style="display:none"><td>Sensor ${index}</td></tr>`).join("");
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     "<!doctype html><table><tbody>"+rows+"</tbody></table>"}));
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{
     effectGate:createEffectGate(),resolveMode:"fast",denseNodeThreshold:10000
   });
   await page.goto(origin+"/sensors");
   assert.equal(await page.locator("tr").count(),3000);
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK");
   const {revision,items,counts}=observed.data;
   assert.ok(counts.dom_nodes>6000);
   const refFor=index=>{
     const ref=items.find(item=>item.name==="Open sensor "+index)?.ref;
     assert.ok(ref,"missing ref for row "+index);
     return {revision,ref};
   };
   for(const index of targets){
     assert.equal((await ui.act_ref({kind:"click",...refFor(index)})).status,"OK");
     assert.equal(await page.locator("tr").nth(index).locator("button").getAttribute("data-clicked"),"yes");
   }
   assert.equal(await page.locator("button[data-clicked=yes]").count(),3);
   assert.equal((await ui.inspect_ref(refFor(0))).status,"OK");
   await page.locator("tr").nth(1499).locator("button").evaluate(button=>{
     const replacement=button.cloneNode();
     replacement.textContent="Different sensor";
     replacement.removeAttribute("data-clicked");
     button.replaceWith(replacement);
   });
   assertStale(await ui.act_ref({kind:"click",...refFor(1499)}),"element_gone");
   assert.equal(await page.getByRole("button",{name:"Different sensor"}).getAttribute("data-clicked"),null);
   assert.equal((await ui.inspect_ref(refFor(2999))).status,"OK");
   // Same element and accessible name, different role: the pinned reference must not resolve.
   await page.locator("tr").nth(2999).locator("button").evaluate(button=>button.setAttribute("role","link"));
   assertStale(await ui.inspect_ref(refFor(2999)),"element_changed");
   const diagnostics=browserDiagnosticsFor(page);
   assert.equal(diagnostics.filter(event=>Object.hasOwn(event,"snapshot_ms")).length,1);
   assert.equal(diagnostics.filter(event=>event.resolve_mode==="fast").length,7);
   t.diagnostic(JSON.stringify(diagnostics));
 }finally{await browser.close();}
});

test("T11 type and chords use native input in a mixed settings form",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const canary="r20-b-password-canary";
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     `<!doctype html><main><h1>Settings</h1>
       <input id="search" type="search" aria-label="Search" value="existing">
       <textarea id="notes" aria-label="Notes">first</textarea>
       <input id="former" aria-label="Former plain field" value="ordinary">
       <div contenteditable="true" role="textbox" aria-label="Editor">rich</div>
       <button>Save</button><button>Reset</button><button>Export</button>
       <form onsubmit="return false"><input id="secret" aria-label="Private field" type="password" value="${canary}"></form>
       </main><script>
       window.keys=[];
       window.submitShortcut=0;
       document.querySelector("#search").addEventListener("keydown",event=>{
         keys.push({key:event.key,ctrl:event.ctrlKey,shift:event.shiftKey});
         if(event.ctrlKey&&event.key==="Enter")submitShortcut++;
       });
       document.querySelector("#secret").addEventListener("input",()=>window.secretEdited=true);
       </script>`}));
   await page.goto(origin+"/settings");
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
     {effectGate:createEffectGate()});
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK");
   const results=[observed];
   const target=name=>{
     const item=observed.data.items.find(item=>item.name===name);
     assert.ok(item?.ref,name);
     return {revision:observed.data.revision,ref:item.ref};
   };
   const act=async(name,action)=>{
     const result=await ui.act_ref({...target(name),...action});
     results.push(result);
     return result;
   };
   const search=page.locator("#search");
   await search.evaluate(node=>{node.focus();node.setSelectionRange(0,3);});
   const appended=await act("Search",{kind:"type",text:"xyz"});
   assert.equal(appended.status,"OK");
   assert.equal(appended.data.outcome,"VALUE_CONFIRMED");
   assert.equal(appended.data.outcome_facts.value_confirmed,true);
   assert.equal(await search.inputValue(),"existingxyz");
   assert.equal(await search.evaluate(node=>node.selectionStart),11);
   assert.deepEqual(await page.evaluate(()=>keys.map(entry=>entry.key)),["x","y","z"]);

   const selectAll=await act("Search",{kind:"press",key:"a",modifiers:["Control"]});
   assert.equal(selectAll.status,"OK");
   assert.equal(selectAll.data.outcome_facts.dispatched,true);
   assert.equal(selectAll.data.outcome_facts.document_changed,false);
   assert.equal(selectAll.data.outcome_facts.route_changed,false);
   assert.deepEqual(await search.evaluate(node=>[node.selectionStart,node.selectionEnd]),[0,11]);
   assert.equal((await act("Search",{kind:"type",text:"replacement"})).status,"OK");
   assert.equal(await search.inputValue(),"replacement");
   assert.equal((await act("Notes",{kind:"type",text:" second"})).status,"OK");
   assert.equal(await page.locator("#notes").inputValue(),"first second");
   assert.equal((await act("Notes",{kind:"press",key:"Tab",modifiers:["Shift"]})).status,"OK");
   assert.equal(await page.evaluate(()=>document.activeElement.id),"search");
   assert.equal((await act("Search",{kind:"press",key:"Enter"})).status,"OK");
   assert.equal(await page.evaluate(()=>submitShortcut),0);
   assert.equal((await act("Search",{kind:"press",key:"Enter",modifiers:["Control"]})).status,"OK");
   assert.equal(await page.evaluate(()=>submitShortcut),1);

   const rich=await act("Editor",{kind:"type",text:"more"});
   assert.equal(rich.status,"OUTCOME_UNVERIFIED");
   assert.equal(rich.data.outcome_facts.value_confirmed,"unknown");
   assert.equal(await page.getByRole("textbox",{name:"Editor"}).textContent(),"richmore");

   const press=page.keyboard.press.bind(page.keyboard);
   page.keyboard.press=async()=>{throw Error("fixture press failure after modifiers go down");};
   try{
     assert.equal((await act("Search",{kind:"press",key:"Enter",modifiers:["Control","Shift"]})).status,"OUTCOME_UNVERIFIED");
   }finally{page.keyboard.press=press;}
   await search.focus();
   await page.keyboard.press("q");
   assert.deepEqual(await page.evaluate(()=>keys.at(-1)),{key:"q",ctrl:false,shift:false});

   assert.equal(observed.data.items.some(item=>item.name==="Private field"),false);
   await page.locator("#former").evaluate((node,value)=>{node.type="password";node.value=value;},canary);
   for(const action of [{kind:"fill",text:"refused"},{kind:"type",text:"refused"},
                        {kind:"press",key:"a",modifiers:["Control"]}]){
     assertStale(await act("Former plain field",action),"element_changed");
   }
   assert.equal(await page.locator("#former").inputValue(),canary);
   assert.equal(await page.locator("#secret").inputValue(),canary);
   assert.equal(await page.evaluate(()=>Boolean(window.secretEdited)),false);
   assert.equal(JSON.stringify(results).includes(canary),false);
 }finally{await browser.close();}
});

test("T12 complex ref actions use native events and verify observable outcomes",{timeout:45000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const canary="r20-c-password-canary";
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:`
     <!doctype html><meta charset="utf-8"><main><h1>Dashboard settings</h1>
     <button id="clicks">Edit widget</button>
     <button id="context">Widget options</button>
     <div role="menu" aria-label="Existing menu"><button role="menuitem">Existing action</button></div>
     <div role="menu" id="menu" aria-label="Widget menu" hidden><button role="menuitem">Move widget</button></div>
     <ol id="widgets"><li><button id="first">First widget</button></li><li><button id="second">Second widget</button></li></ol>
     <button draggable="true" id="native-source">Native source</button>
     <button id="native-target">Native target</button>
     <input id="range" type="range" min="0" max="10" step="0.5" value="1" aria-label="Range">
     <div id="aria" role="slider" tabindex="0" aria-label="Threshold"
       aria-valuemin="0" aria-valuemax="10" aria-valuenow="1"></div>
     <input id="former" aria-label="Editable setting" value="ordinary">
     <form onsubmit="return false"><input id="secret" type="password" aria-label="Private field" value="${canary}"></form>
     </main><style>
       #widgets {display:flex; gap:180px; list-style:none;}
       button {min-width:100px; min-height:28px;}
       #native-target {margin-left:180px;}
       #aria {width:150px;height:25px;background:#595;}
     </style><script>
       const get=id=>document.getElementById(id);
       const first=get("first"),second=get("second"),widgets=get("widgets");
       window.events={click:0,dblclick:0,context:0,moves:0,starts:0,drops:0,range:[],buttons:1};
       get("clicks").addEventListener("click",()=>events.click++);
       get("clicks").addEventListener("dblclick",()=>events.dblclick++);
       get("context").addEventListener("contextmenu",event=>{
         event.preventDefault();
         events.context++;
         if(events.context===1)get("menu").hidden=false;
       });
       let dragging=false,pointerTargetReady=false,nativeTargetReady=false;
       second.addEventListener("pointerenter",()=>requestAnimationFrame(()=>{pointerTargetReady=true;}));
       first.addEventListener("pointerdown",()=>{dragging=true;events.moves=0;});
       document.addEventListener("pointermove",event=>{
         events.buttons=event.buttons;
         if(dragging&&event.buttons===1)events.moves++;
       });
       document.addEventListener("pointerup",event=>{
         if(dragging&&pointerTargetReady&&events.moves>=7&&second.contains(event.target))widgets.prepend(second.parentElement);
         dragging=false;
       });
       get("native-source").addEventListener("dragstart",event=>{
         events.starts++;
         event.dataTransfer.setData("text/plain","widget");
       });
       get("native-target").addEventListener("dragenter",()=>{
         requestAnimationFrame(()=>{nativeTargetReady=true;});
       });
       get("native-target").addEventListener("dragover",event=>{
         if(nativeTargetReady)event.preventDefault();
       });
       get("native-target").addEventListener("drop",event=>{
         event.preventDefault();
         if(event.dataTransfer.getData("text/plain")==="widget")events.drops++;
       });
       const range=get("range"),aria=get("aria");
       for(const type of ["input","change"])range.addEventListener(type,event=>events.range.push([event.type,range.value]));
       aria.addEventListener("keydown",event=>{
         const value=Number(aria.getAttribute("aria-valuenow"));
         const next={ArrowRight:value+1,ArrowLeft:value-1,Home:0,End:10}[event.key];
         if(next!==undefined)aria.setAttribute("aria-valuenow",String(Math.max(0,Math.min(10,next))));
       });
     </script>`}));
   await page.goto(origin+"/complex-controls");
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
     {effectGate:createEffectGate()});
   const results=[];
   let observed;
   const observe=async()=>{
     observed=await ui.observe({view:"compact"});
     assert.equal(observed.status,"OK");
     results.push(observed);
   };
   await observe();
   const ref=name=>{
     const item=observed.data.items.find(item=>item.name===name);
     assert.ok(item?.ref,name);
     return item.ref;
   };
   const act=async(name,kind,args={})=>{
     const result=await ui.act_ref({kind,revision:observed.data.revision,ref:ref(name),...args});
     results.push(result);
     return result;
   };
   for(let i=0;i<2;i++)assert.equal((await act("Edit widget","click")).status,"OK");
   assert.deepEqual(await page.evaluate(()=>[events.click,events.dblclick]),[2,0]);
   const double=await act("Edit widget","dblclick");
   assert.equal(double.status,"OK");
   assert.equal(double.data.outcome_facts.dispatched,true);
   assert.deepEqual(await page.evaluate(()=>[events.click,events.dblclick]),[4,1]);

   const context=await act("Widget options","contextclick");
   assert.equal(context.status,"OK");
   assert.equal(context.data.outcome_facts.menu_or_dialog_appeared,true);
   await observe();
   assert.ok(observed.data.items.some(item=>item.role==="menu"&&item.name==="Widget menu"));
   assert.equal((await act("Widget options","contextclick")).data.outcome_facts.menu_or_dialog_appeared,false);

   const drag=await act("First widget","drag",{target_ref:ref("Second widget")});
   assert.equal(drag.status,"OK");
   assert.equal(drag.data.outcome_facts.dispatched,true);
   assert.deepEqual(await page.locator("#widgets button").allTextContents(),["Second widget","First widget"]);
   assert.ok(await page.evaluate(()=>events.moves)>=7);
   await observe();
   const native=await act("Native source","drag",{target_ref:ref("Native target")});
   assert.equal(native.status,"OK");
   assert.equal(native.data.outcome_facts.drop_observed,true);
   const [starts,drops]=await page.evaluate(()=>[events.starts,events.drops]);
   assert.ok(starts===1||starts===2);
   assert.equal(drops,1);
   await page.mouse.move(12,12);
   assert.equal(await page.evaluate(()=>events.buttons),0);

   const move=page.mouse.move.bind(page.mouse);
   let calls=0;
   page.mouse.move=async(...args)=>{
     if(++calls===3)throw Error("fixture move failure");
     return move(...args);
   };
   try{
     await observe();
     assert.equal((await act("First widget","drag",{target_ref:ref("Second widget")})).status,"OUTCOME_UNVERIFIED");
   }finally{page.mouse.move=move;}
   await page.mouse.move(20,20);
   assert.equal(await page.evaluate(()=>events.buttons),0);

   for(const [name,value] of [["Range",5.5],["Threshold",7]]){
     const slide=await act(name,"slide",{value});
     assert.equal(slide.status,"OK");
     assert.equal(slide.data.outcome_facts.value_confirmed,true);
     assert.equal((await act(name,"slide",{value:11})).status,"INVALID_INPUT");
   }
   assert.equal(await page.locator("#range").inputValue(),"5.5");
   assert.deepEqual(await page.evaluate(()=>events.range),[["input","5.5"],["change","5.5"]]);
   assert.equal(await page.locator("#aria").getAttribute("aria-valuenow"),"7");
   await page.locator("#range").evaluate(node=>{
     node.addEventListener("change",()=>{node.value="5.5";},{once:true});
   });
   const reverted=await act("Range","slide",{value:8});
   assert.equal(reverted.status,"OUTCOME_UNVERIFIED");
   assert.equal(reverted.data.outcome_facts.value_confirmed,false);
   assert.equal(await page.locator("#range").inputValue(),"5.5");
   assert.deepEqual(await page.evaluate(()=>events.range.slice(2)),[["input","8"],["change","8"]]);

   assert.ok(!observed.data.items.some(item=>item.name==="Private field"));
   const former=ref("Editable setting");
   await page.locator("#former").evaluate((node,value)=>{node.type="password";node.value=value;},canary);
   for(const [kind,args] of [["dblclick",{}],["contextclick",{}],["slide",{value:1}],
     ["drag",{target_ref:ref("First widget")}]]){
     assertStale(await act("Editable setting",kind,args),"element_changed");
   }
   assertStale(await act("First widget","drag",{target_ref:former}),"element_changed");
   assert.equal(await page.locator("#former").inputValue(),canary);
   assert.equal(await page.locator("#secret").inputValue(),canary);
   assert.equal(JSON.stringify(results).includes(canary),false);
 }finally{await browser.close();}
});

test("T12 point actions dispatch at exact CSS viewport coordinates at DPR 1 and 2",{timeout:45000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 const canary="r20-c2-password-canary";
 try{
   for(const dpr of [1,2]){
     const context=await browser.newContext({viewport:{width:540,height:400},deviceScaleFactor:dpr});
     try{
       const page=await context.newPage();
       await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
         new URL(route.request().url()).pathname==="/child"?
           '<button style="position:absolute;left:10px;top:10px" onclick="this.dataset.clicked=1">Frame control</button>':`
         <!doctype html><meta charset="utf-8">
         <style>
           body {height:1400px;margin:0}
           canvas {position:absolute;left:20px;top:140px;border:0}
           #secret,#cover {position:absolute;left:350px;top:150px;width:100px;height:24px;box-sizing:border-box}
           #cover {background:#bbb}
           iframe {position:absolute;left:350px;top:210px;width:155px;height:90px;border:0}
         </style>
         <canvas width="280" height="160" aria-label="Chart"></canvas>
         <form onsubmit="return false"><input id="secret" type="password" value="${canary}"></form>
         <div id="cover" hidden>Overlay</div>
         <iframe src="/child"></iframe>
         <div style="position:absolute;left:20px;top:330px"><button>Save</button> <button>Reset</button> <button>Export</button> <button>Share</button></div>
         <script>
           const canvas=document.querySelector("canvas");
           const ctx=canvas.getContext("2d"),box=canvas.getBoundingClientRect();
           window.events=[];
           for(const name of ["click","dblclick","contextmenu","pointermove","pointerdown","pointerup"]){
             canvas.addEventListener(name,event=>{
               if(name==="contextmenu"){
                 event.preventDefault();
                 const menu=document.createElement("div");
                 menu.setAttribute("role","menu");
                 menu.textContent="Chart menu";
                 document.body.append(menu);
               }
               events.push([name,event.clientX,event.clientY,event.button,event.buttons]);
               if(name==="click")ctx.fillRect(event.clientX-box.left,event.clientY-box.top,1,1);
             });
           }
         </script>`}));
       await page.goto(origin+"/point-controls");
       assert.equal(await page.evaluate(()=>devicePixelRatio),dpr);
       const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
         {effectGate:createEffectGate()});
       const observe=async()=>{
         const observed=await ui.observe({view:"compact"});
         assert.equal(observed.status,"OK");
         return observed.data.revision;
       };
       let revision=await observe();
       const act=(kind,x,y,extra={})=>ui.act_point({revision,kind,x,y,...extra});
       const events=()=>page.evaluate(()=>window.events);
       for(const [kind,x,y,event] of [
         ["click",46,163,"click"],["dblclick",69,173,"dblclick"],
         ["contextclick",81,183,"contextmenu"],["hover",104,192,"pointermove"]
       ]){
         const result=await act(kind,x,y);
         assert.equal(result.status,"OK",JSON.stringify(result));
         assert.equal(result.data.outcome,"DISPATCHED");
         assert.equal(result.data.outcome_facts.dispatched,true);
         if(kind==="contextclick")assert.equal(result.data.outcome_facts.menu_or_dialog_appeared,true);
         assert.equal(result.data.name,"Chart");
         assert.deepEqual((await events()).filter(item=>item[0]===event).at(-1).slice(0,3),[event,x,y]);
       }
       assert.equal(await page.locator("canvas").evaluate(canvas=>
         canvas.getContext("2d").getImageData(26,23,1,1).data[3]),255);
       const drag=await act("drag",120,201,{to:{x:216,y:249}});
       assert.equal(drag.status,"OK",JSON.stringify(drag));
       const dragged=await events();
       assert.deepEqual(dragged.filter(item=>item[0]==="pointerdown").at(-1),["pointerdown",120,201,0,1]);
       assert.deepEqual(dragged.filter(item=>item[0]==="pointerup").at(-1),["pointerup",216,249,0,0]);
       assert.ok(dragged.filter(item=>item[0]==="pointermove"&&item[4]===1).length>=7);

       const refused=await act("click",363,160);
       assert.deepEqual(refused,{status:"FORBIDDEN"});
       await page.locator("#cover").evaluate(node=>{node.hidden=false;});
       assert.deepEqual(await act("click",363,160),{status:"FORBIDDEN"});
       assert.equal(await page.locator("#secret").inputValue(),canary);
       const framed=await act("click",390,232);
       assert.equal(framed.status,"OK",JSON.stringify(framed));
       assert.equal(framed.data.in_frame,true);
       assert.equal(framed.data.role,"button");
       assert.equal(framed.data.name,"Frame control");
       assert.equal(await page.frameLocator("iframe").getByRole("button").getAttribute("data-clicked"),"1");

       const beforeScroll=await events();
       await page.evaluate(()=>scrollTo(0,120));
       assert.equal(await page.evaluate(()=>scrollY),120);
       const stale=await act("click",45,67);
       assert.equal(stale.status,"STALE_REFERENCE");
       assert.match(stale.data.hint,/reobserve/iu);
       assert.deepEqual(await events(),beforeScroll);
       revision=await observe();
       assert.equal((await act("click",45,67)).status,"OK");
       assert.deepEqual((await events()).at(-1).slice(0,3),["click",45,67]);
       await page.setViewportSize({width:510,height:400});
       assert.equal((await act("click",46,67)).status,"STALE_REFERENCE");
       assert.deepEqual((await events()).at(-1).slice(0,3),["click",45,67]);
     }finally{await context.close();}
   }
 }finally{await browser.close();}
});

test("T12 a point action dispatches the page's own request like any pointer click, once per click",{timeout:20000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage();
   const gate=createEffectGate({adapter:()=>true});
   let saves=0;
   await page.route(origin+"/**",async route=>{
     const request=route.request(),url=new URL(request.url());
     if(url.pathname==="/save"){
       const body=request.postDataBuffer();
       if(!gate.allow({url,method:request.method(),body,fetchDest:"empty"}))return route.abort();
       saves++;
       return route.fulfill({status:200,body:"saved"});
     }
     return route.fulfill({contentType:"text/html",body:`
       <!doctype html><button style="position:absolute;left:40px;top:40px"
         onclick="fetch('/save',{method:'POST',body:'widget'}).then(r=>r.text()).then(text=>document.querySelector('output').textContent=text).catch(()=>{})">
         Save widget
       </button><output></output>`});
   });
   await page.goto(origin+"/effects");
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:gate});
   const click=async()=>{
     const observation=await ui.observe({view:"compact"});
     assert.equal(observation.status,"OK");
     return ui.act_point({revision:observation.data.revision,x:64,y:49,kind:"click"});
   };
   // Converted from the effect confirmation boundary: the Universal Browser dispatches the click, so each click is one request.
   const first=await click();
   assert.equal(first.status,"OK",JSON.stringify(first));
   assert.equal(saves,1);
   assert.equal(await page.locator("output").textContent(),"saved");
   assert.equal((await click()).status,"OK");
   assert.equal(saves,2,"a second click is a second request, never a replay of the first");
 }finally{await browser.close();}
});

test("A1 dense interactive observation returns operable viewport controls",{timeout:90000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const page=await browser.newPage({viewport:{width:1200,height:800}});
   await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
     "<!doctype html>"+'<span></span>'.repeat(7000)+
     Array.from({length:60},(_,i)=>`<button>In view ${i}</button>`).join("")+
     '<div style="height:900px"></div>'+
     Array.from({length:300},(_,i)=>`<button>Below ${i}</button>`).join("")}));
   await page.goto(origin+"/dense");
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),snapshotBudgetMs:30000});
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK");
   assert.ok(observed.data.counts.dom_nodes>=7000);
   assert.equal(observed.data.items.filter(item=>item.name?.startsWith("In view ")).length,60);
   assert.ok(!observed.data.items.some(item=>item.name?.startsWith("Below ")));
   const {revision,items}=observed.data;
   assert.equal((await ui.inspect_ref({revision,ref:items[0].ref})).status,"OK");
   await page.getByRole("button",{name:"In view 0",exact:true}).evaluate(node=>node.replaceWith(node.cloneNode(true)));
   assert.equal((await ui.inspect_ref({revision,ref:items[0].ref})).status,"STALE_REFERENCE");
   await page.evaluate(()=>window.scrollTo(0,950));
   const next=await ui.observe({view:"interactive"});
   assert.ok(next.data.items.some(item=>item.name?.startsWith("Below ")&&item.ref));
 }finally{await browser.close();}
});

test("O-03 navigation isolates credential fields during late cross-origin frame insertion",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   for(const credential of [false,true]){
     const page=await browser.newPage();
     const remote="https://frames.invalid";
     await page.route(remote+"/**",route=>route.fulfill({contentType:"text/html",body:
       route.request().url().endsWith("/14")&&credential?
         '<input type="password" aria-label="Private canary" value="Secret canary">':
         '<button>Frame control</button>'}));
     await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
       '<!doctype html><button>Main control</button>'}));
     const locator=page.locator.bind(page);
     let inserted=false;
     page.locator=(selector,...args)=>{
       const result=locator(selector,...args);
       if(selector.endsWith("iframe, frame")&&!inserted){
         const count=result.count.bind(result);
         result.count=async()=>{
           inserted=true;
           await page.evaluate(async remote=>{
             await Promise.all(Array.from({length:15},(_,i)=>new Promise(resolve=>{
               const frame=document.createElement("iframe");
               frame.onload=resolve;
               frame.src=remote+"/"+i;
               document.body.append(frame);
             })));
           },remote);
           return count();
         };
       }
       return result;
     };
     const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
       {publicContext:true,effectGate:createEffectGate(),siteMatcher:publicSiteMatcher});
     const result=await ui.navigate({surface:"page",url:origin+"/frames"});
     assert.equal(result.status,"OK",JSON.stringify(result));
     assert.equal(page.frames().length,16);
     const observed=await ui.observe({view:"interactive"});
     assert.equal(observed.status,"OK");
     assert.equal(observed.data.credential_fields,Number(credential));
     assert.ok(observed.data.items.some(item=>item.name==="Main control"&&item.ref));
     assert.doesNotMatch(JSON.stringify(observed),/Private canary|Secret canary/u);
     if(credential)assert.ok(observed.data.items.some(item=>item.credential&&!item.ref&&!item.value));
     await page.close();
   }
 }finally{await browser.close();}
});

test("F5 ordinary page with rotating ad frames stays observable; credential frames stay isolated",{timeout:90000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   for(const credential of [false,true]){
     const page=await browser.newPage();
     const remote="https://ads.invalid";
     let served=0;
     await page.route(remote+"/**",route=>{
       served++;
       return route.fulfill({contentType:"text/html",body:
         credential&&route.request().url().endsWith("/pw")?
           '<input type="password" aria-label="Private canary" value="Secret canary">':
           `<button>Ad ${served}</button>`});
     });
     await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:
       '<!doctype html><main><button>Main control</button><a href="/next">Next page</a></main><div id="ads"></div>'+
       '<script>let n=0;setInterval(()=>{const ads=document.getElementById("ads");'+
       'while(ads.children.length>12)ads.firstChild.remove();'+
       'for(let i=0;i<4;i++){const f=document.createElement("iframe");f.src="'+remote+'/"+(n++);ads.append(f);}},1000);'+
       (credential?'{const f=document.createElement("iframe");f.src="'+remote+'/pw";document.body.append(f);}':'')+
       '</script>'}));
     const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),
       {publicContext:true,effectGate:createEffectGate(),siteMatcher:publicSiteMatcher,snapshotBudgetMs:30000});
     {const nv=await ui.navigate({surface:"page",url:origin+"/ads"});assert.equal(nv.status,"OK","NAV "+JSON.stringify(nv));}
     await page.waitForFunction(()=>document.querySelectorAll("iframe").length>=8);
     let observed;
     for(let attempt=0;attempt<3;attempt++){
       observed=await ui.observe({view:"interactive"});
       if(observed.status==="OK")break;
     }
     assert.equal(observed.status,"OK",JSON.stringify(observed));
     assert.equal(observed.data.credential_fields,Number(credential));
     const main=observed.data.items.find(item=>item.name==="Main control"&&item.ref);
     assert.ok(main,"main-document control stays operable");
     assert.doesNotMatch(JSON.stringify(observed),/Private canary|Secret canary/u);
     if(credential)assert.ok(observed.data.items.some(item=>item.credential&&!item.ref&&!item.value));
     // Ad frames keep rotating; main-document refs of the observation stay valid.
     await page.waitForTimeout(400);
     const inspected=await ui.inspect_ref({revision:observed.data.revision,ref:main.ref});
     assert.equal(inspected.status,"OK",JSON.stringify(inspected));
     await page.close();
   }
 }finally{await browser.close();}
});

test("filling a rich-text field (contenteditable, as in webmail bodies) with doubled or trailing spaces is confirmed, and a page that rewrites it is not",{timeout:30000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   const body=`<main><h1>Compose</h1><div role="textbox" aria-label="Message body" contenteditable="true" style="min-height:3em;border:1px solid"></div>
<input aria-label="Subject"></main>`;
   await context.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body}));
   const page=await context.newPage();
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
   await page.goto(origin+"/compose");
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK",JSON.stringify(observed));
   const field=observed.data.items.find(item=>item.name==="Message body");
   assert.ok(field,"the rich-text field is observed: "+JSON.stringify(observed.data.items.map(item=>[item.role,item.name])));
   for(const text of ["single line","two  spaces and a trailing space ","Hello, world."]){
     const result=await ui.act_ref({kind:"fill",revision:observed.data.revision,ref:field.ref,text});
     assert.equal(result.status,"OK",JSON.stringify(text)+" "+JSON.stringify(result));
     assert.equal(result.data.outcome,"VALUE_CONFIRMED");
   }
   // A page that rewrites what was typed is still reported as unverified.
   await page.getByRole("textbox",{name:"Message body"}).evaluate(node=>{node.addEventListener("input",()=>{node.textContent="rewritten by the page";});});
   const rewritten=await ui.act_ref({kind:"fill",revision:observed.data.revision,ref:field.ref,text:"expected text"});
   assert.equal(rewritten.status,"OUTCOME_UNVERIFIED");
   assert.deepEqual(rewritten.data.outcome_facts,{value_confirmed:false,field_kind:"rich_text",field_state:"changed",dispatched:true},"the facts name the field kind and state and never its content");
 }finally{await browser.close();}
});

// Webmail recipient fields ("To") turn typed text into a chip and empty the input. The value then no longer reads back, so the
// fill cannot be confirmed; it must stay unverified (never claimed as done) but the facts say the page consumed the value, so the
// next step is to look at the page rather than type the address again.
test("a recipient-style combobox that turns the typed text into a chip stays unverified and reports that the field was emptied",{timeout:30000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   const body=`<main><h1>Compose</h1>
<div id="to"><input role="combobox" aria-label="To" aria-autocomplete="list"></div>
<input aria-label="Subject"></main>
<script>
 const input=document.querySelector('[aria-label=To]');
 input.addEventListener('input',()=>{
  if(/^\\S+@\\S+\\.\\S+$/.test(input.value)){
   const chip=document.createElement('span');chip.className='chip';chip.textContent=input.value;
   document.getElementById('to').prepend(chip);input.value='';
  }
 });
</script>`;
   await context.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body}));
   const page=await context.newPage();
   const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
   await page.goto(origin+"/compose");
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK",JSON.stringify(observed));
   const field=observed.data.items.find(item=>item.name==="To");
   assert.ok(field,"the combobox is observed: "+JSON.stringify(observed.data.items.map(item=>[item.role,item.name])));
   const result=await ui.act_ref({kind:"fill",revision:observed.data.revision,ref:field.ref,text:"person@example.test"});
   assert.equal(result.status,"OUTCOME_UNVERIFIED",JSON.stringify(result));
   assert.deepEqual(result.data.outcome_facts,{value_confirmed:false,field_kind:"form_field",field_state:"emptied",dispatched:true});
   assert.equal(await page.locator(".chip").count(),1,"the page did turn it into exactly one chip: nothing was typed twice");
   assert.equal(JSON.stringify(result).includes("person@example.test"),false,"the address is not echoed in the facts");
 }finally{await browser.close();}
});

test("C24 an incidental click mutation cannot confirm the old readiness witness",async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage();
  await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:`
   <main><h1>Old results</h1><button>Search</button></main>
   <script>
   document.querySelector("button").onclick=event=>{
    event.currentTarget.classList.add("pressed");
    setTimeout(()=>document.querySelector("h1").textContent="New results",300);
   };
   </script>`}));
  await page.goto(origin+"/results");
  const ui=createPageNavigation(page,origin,async()=>({authenticated:true}));
  const observed=await ui.observe({view:"compact"});
  const result=await ui.act_ref({kind:"click",revision:observed.data.revision,
   ref:observed.data.items.find(item=>item.name==="Search").ref});
  assert.equal(result.status,"OK");
  const readiness=await ui.ready({target:{surface:"page"},wait_ms:100,
   witnesses:[{role:"heading",name:"Old results"}]});
  assert.notEqual(readiness.data.state,"READY");
  assert.equal(result.data.outcome_facts.loading,false);
  assert.equal(await page.locator("h1").textContent(),"New results");
 }finally{await browser.close();}
});

test("C24 explicit navigation waits for an application fetch scheduled after load",async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage();
  await page.route(origin+"/**",route=>route.request().url()===origin+"/data"?
   route.fulfill({body:"Fresh results"}):route.fulfill({contentType:"text/html",body:`
    <main><h1>Old results</h1></main><script>
    addEventListener("load",()=>setTimeout(async()=>{
     document.querySelector("h1").textContent=await (await fetch("/data")).text();
    },150));
    </script>`}));
  const ui=createPageNavigation(page,origin,async()=>({authenticated:true}));
  const result=await ui.navigate({surface:"page",path:"/results"});
  assert.equal(result.status,"OK");
  assert.equal(result.data.outcome_detail,"content_ready");
  assert.equal(await page.locator("h1").textContent(),"Fresh results");
 }finally{await browser.close();}
});

function richTextLines(root){
 const out=[];
 let cur=null;
 const open=()=>{if(cur===null)cur="";};
 const close=()=>{if(cur!==null){out.push(cur);cur=null;}};
 function walk(node){
  for(const child of node.childNodes){
   if(child.nodeType===3&&child.data!==""){
    open();
    cur+=child.data;
   }else if(child.nodeType===1){
    const style=getComputedStyle(child);
    if(child.hidden||style.display==="none"||style.visibility==="hidden")continue;
    if(child.nodeName==="BR"){open();close();continue;}
    const block=!style.display.startsWith("inline");
    if(block)close();
    walk(child);
    if(block)close();
   }
  }
 }
 walk(root);
 close();
 return out;
}

test("C33 fill verifies rendered rich text and ordinary values while detecting dropped characters",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({serviceWorkers:"block"})).newPage();
  const body=`<!doctype html><main>
    <div aria-label="Plain editor" role="textbox" contenteditable="true" style="min-height:2em"></div>
    <div aria-label="Editor" role="textbox" aria-multiline="true" contenteditable="true" style="white-space:pre-wrap;min-height:2em"></div>
    <div aria-label="Native editor" role="textbox" contenteditable="true" style="min-height:2em"></div>
    <div aria-label="Hidden-only editor" role="textbox" contenteditable="true" style="min-height:2em"></div>
    <div aria-label="Truncating editor" role="textbox" contenteditable="true" style="min-height:2em"></div>
    <textarea aria-label="Notes"></textarea><input aria-label="Title">
    </main><script>
    ${richTextLines.toString()}
    let pending=false;
    document.querySelector('[aria-label="Editor"]').addEventListener("input",event=>{
      if(pending)return;
      pending=true;
      const editor=event.currentTarget;
      requestAnimationFrame(()=>{
        pending=false;
        const text=richTextLines(editor).join("\\n").replaceAll("\\u00a0"," ");
        editor.replaceChildren(...text.split("\\n").map(line=>{
          const block=document.createElement("div");
          block.textContent=line.replaceAll(" ","\\u00a0");
          if(!line)block.append(document.createElement("br"));
          return block;
        }));
        if(editor.lastElementChild && !editor.lastElementChild.lastElementChild)
          editor.lastElementChild.append(document.createElement("br"));
        const hidden=document.createElement("span");
        hidden.hidden=true;
        hidden.textContent="editor metadata";
        editor.prepend(hidden);
      });
    });
    document.querySelector('[aria-label="Truncating editor"]').addEventListener("input",event=>{
      const editor=event.currentTarget;
      editor.textContent=editor.innerText.slice(0,-2);
    });
    document.querySelector('[aria-label="Hidden-only editor"]').addEventListener("input",event=>{
      const editor=event.currentTarget;
      const hidden=document.createElement("span");
      hidden.hidden=true;
      hidden.textContent=editor.textContent;
      editor.replaceChildren(hidden);
    });
    </script>`;
  await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body}));
  await page.goto(origin+"/compose");
  for(const [html,expected] of [
   ["<div>a<br></div>",["a"]],
   ["<div><br></div>",[""]],
   ["a<div><br></div><div>b</div>",["a","","b"]],
   ["a<br>b",["a","b"]],
   ["<div>a</div><div>b</div>",["a","b"]],
   ["<p>a</p><p>b</p>",["a","b"]],
   ['<span hidden>metadata</span>a<span style="display:none">hidden</span><span style="visibility:hidden">hidden</span>b',["ab"]]
  ]){
   const actual=await page.evaluate(html=>{
    const root=document.createElement("div");
    root.innerHTML=html;
    document.body.append(root);
    const lines=richTextLines(root);
    root.remove();
    return lines;
   },html);
   assert.deepEqual(actual,expected,html);
  }
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  for(const [name,text,outcome] of [
   ["Plain editor","Two  spaces and a trailing space ","VALUE_CONFIRMED"],
   ["Editor","One  line ","VALUE_CONFIRMED"],
   ["Editor","First  line\n\nSecond line","VALUE_CONFIRMED"],
   ["Native editor","First  line\n\nSecond line","VALUE_CONFIRMED"],
   ["Hidden-only editor","Hidden value","OUTCOME_UNVERIFIED"],
   ["Notes","Line one\n\tLine two","VALUE_CONFIRMED"],
   ["Title","Exact title","VALUE_CONFIRMED"],
   ["Truncating editor","Keep all characters","OUTCOME_UNVERIFIED"]
  ]){
   const observation=await ui.observe({view:"interactive"});
   const field=observation.data.items.find(item=>item.name===name);
   assert.ok(field,name);
   const result=await ui.act_ref({kind:"fill",revision:observation.data.revision,ref:field.ref,text});
   const locator=page.getByRole("textbox",{name,exact:true});
   if(outcome==="OUTCOME_UNVERIFIED"){
    assert.equal(result.status,outcome,JSON.stringify(result));
    assert.equal(result.data.outcome_facts.value_confirmed,false);
    assert.equal(result.data.outcome_facts.dispatched,true);
    assert.equal(result.data.outcome_facts.field_state,name==="Hidden-only editor"?"emptied":"changed");
    if(name==="Hidden-only editor")assert.equal(await locator.textContent(),text);
   }else{
    assert.equal(result.status,"OK",JSON.stringify([name,result]));
    assert.equal(result.data.outcome,outcome);
    if(name==="Plain editor"){
     assert.equal((await locator.textContent()).replaceAll("\u00a0"," "),text);
    }else if(name==="Editor"){
     const readback=await locator.evaluate(node=>({
      raw:node.textContent.replaceAll("\u00a0"," "),
      lines:richTextLines(node).map(line=>line.replaceAll("\u00a0"," ")),
      trailingBreak:node.lastElementChild?.lastChild?.nodeName==="BR"
     }));
     assert.notEqual(readback.raw,text);
     assert.ok(readback.trailingBreak);
     assert.deepEqual(readback.lines,text.split("\n"));
    }else if(name==="Native editor"){
     const lines=await locator.evaluate(node=>richTextLines(node).map(line=>line.replaceAll("\u00a0"," ")));
     assert.deepEqual(lines,text.split("\n"));
    }else assert.equal(await locator.inputValue(),text);
   }
  }
 }finally{await browser.close();}
});

test("C37 fill confirms trailing empty blocks and preserves other rendered line differences",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({serviceWorkers:"block"})).newPage();
  const body=`<!doctype html><main>
    <div aria-label="Editor" role="textbox" aria-multiline="true" contenteditable="true" style="white-space:pre-wrap;min-height:2em"></div>
    </main><script>
    ${richTextLines.toString()}
    const editor=document.querySelector('[contenteditable]');
    editor.addEventListener("input",()=>{
      editor.querySelectorAll("[data-extra]").forEach(node=>node.remove());
      const lines=richTextLines(editor).join("\\n").replaceAll("\u00a0"," ").split("\\n");
      const {mode,count}=editor.dataset;
      if(mode==="remove-interior"){const kept=lines.filter((line,index)=>line!==""||index===0||index===lines.length-1);lines.splice(0,lines.length,...kept);}
      if(mode==="asked-trailing" && lines.at(-1)!=="")lines.push("");
      const block=line=>{
        const div=document.createElement("div");
        if(line==="")div.append(document.createElement("br"));
        else div.textContent=line.replaceAll(" ","\u00a0");
        return div;
      };
      editor.replaceChildren(...lines.map(block));
      // Force confirmation to use rendered lines, as DOM text includes editor metadata.
      const metadata=document.createElement("span");
      metadata.hidden=true;
      metadata.dataset.extra="";
      metadata.textContent="metadata";
      editor.prepend(metadata);
      if(mode==="visible"){const extra=block("extra");extra.dataset.extra="";editor.append(extra);}
      if(mode==="leading"){const lead=block("");lead.dataset.extra="";editor.prepend(lead);}
      for(let i=0;i<Number(count);i++){
        const empty=block("");
        if(i===1){
          const container=document.createElement("div");
          container.dataset.extra="";
          container.append(empty);
          editor.append(container);
        }else{empty.dataset.extra="";editor.append(empty);}
      }
    });
    </script>`;
  await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html; charset=utf-8",body}));
  await page.goto(origin+"/compose");
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  const editor=page.getByRole("textbox",{name:"Editor",exact:true});
  for(const [mode,count,text,expectedLines,confirmed] of [
   ["append",1,"Hello world",["Hello world",""],true],
   ["append",2,"a\n\nb",["a","","b","",""],true],
   ["append",3,"Two  spaces and a trailing space ",["Two  spaces and a trailing space ","","",""],true],
   ["visible",1,"a",["a","extra",""],false],
   ["leading",0,"a",["","a"],false],
   ["remove-interior",0,"a\n\nb",["a","b"],false],
   ["asked-trailing",1,"a\n",["a","",""],false]
  ]){
   await editor.evaluate((node,{mode,count})=>{
    node.replaceChildren();
    Object.assign(node.dataset,{mode,count});
   },{mode,count});
   const observation=await ui.observe({view:"interactive"});
   const field=observation.data.items.find(item=>item.name==="Editor");
   assert.ok(field,mode);
   const result=await ui.act_ref({kind:"fill",revision:observation.data.revision,ref:field.ref,text});
   const actualLines=await editor.evaluate(node=>richTextLines(node).map(line=>line.replaceAll("\u00a0"," ")));
   assert.deepEqual(actualLines,expectedLines,mode);
   if(confirmed){
    assert.equal(result.status,"OK",mode);
    assert.equal(result.data.outcome,"VALUE_CONFIRMED",mode);
   }else{
    assert.equal(result.status,"OUTCOME_UNVERIFIED",mode);
    assert.deepEqual(result.data.outcome_facts,{dispatched:true,value_confirmed:false,field_kind:"rich_text",field_state:"changed"},mode);
   }
  }
 }finally{await browser.close();}
});

// Gmail, 2026-12-29: a text typed into the body of a mail came behind the signature, whatever key had moved the caret before.
test("a text goes where a key or a click put the caret in a rich-text editor, and to its end otherwise",{timeout:60000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({serviceWorkers:"block"})).newPage();
  const body=`<!doctype html><main><div role="textbox" aria-label="Body" contenteditable="true" style="font:16px monospace;padding:0"><div>Hello</div><div>-- signature</div></div>
   <textarea aria-label="Notes">one</textarea></main>`;
  await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body}));
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  const editor=page.getByRole("textbox",{name:"Body"}),lines=async()=>(await editor.innerText()).replaceAll("\u00a0"," ").split("\n").filter(Boolean);
  const act=async(name,more)=>{
   const seen=await ui.observe({view:"interactive"}),field=seen.data.items.find(item=>item.name===name);
   const result=await ui.act_ref({revision:seen.data.revision,ref:field.ref,...more});
   assert.equal(result.data?.outcome_facts?.dispatched??result.status==="OK",true,JSON.stringify(result));
  };
  const open=async()=>{await page.goto(origin+"/mail?"+Math.random());};
  // Nothing was said about a place: behind everything, as before.
  await open();
  await act("Body",{kind:"type",text:"!"});
  assert.deepEqual(await lines(),["Hello","-- signature!"]);
  // Moved to the start and to the end of the first line.
  await open();
  await act("Body",{kind:"press",key:"Home",modifiers:["Control"]});
  await act("Body",{kind:"type",text:"Oh. "});
  await act("Body",{kind:"press",key:"End"});
  await act("Body",{kind:"type",text:" Rick"});
  await act("Body",{kind:"type",text:","});
  await act("Body",{kind:"press",key:"Enter"});
  await act("Body",{kind:"type",text:"the report is attached."});
  assert.deepEqual(await lines(),["Oh. Hello Rick,","the report is attached.","-- signature"]);
  // What is marked stays: the text goes on behind it.
  await act("Body",{kind:"press",key:"Home",modifiers:["Shift"]});
  await act("Body",{kind:"type",text:" Thanks."});
  assert.deepEqual(await lines(),["Oh. Hello Rick,","the report is attached. Thanks.","-- signature"]);
  // A click at a point says it too, and a click on the editor as a whole does not.
  await open();
  const box=await editor.boundingBox(),seen=await ui.observe({view:"interactive"});
  assert.equal((await ui.act_point({revision:seen.data.revision,x:Math.round(box.x+box.width-20),y:Math.round(box.y+8),kind:"click"})).status,"OK");
  await act("Body",{kind:"type",text:" there"});
  assert.deepEqual(await lines(),["Hello there","-- signature"]);
  await act("Body",{kind:"click"});
  await act("Body",{kind:"type",text:"."});
  assert.deepEqual(await lines(),["Hello there","-- signature."]);
  // A plain field is appended to as long as nothing was said about a place, and written in where the caret was put.
  await act("Notes",{kind:"type",text:" two"});
  assert.equal(await page.getByRole("textbox",{name:"Notes"}).inputValue(),"one two");
  await act("Notes",{kind:"press",key:"Home"});
  await act("Notes",{kind:"type",text:"zero "});
  const notes=page.getByRole("textbox",{name:"Notes"});
  assert.equal(await notes.inputValue(),"zero one two");
  await act("Notes",{kind:"press",key:"ArrowLeft"});
  await act("Notes",{kind:"type",text:"!"});
  assert.equal(await notes.inputValue(),"zero! one two");
  const rect=await notes.boundingBox(),revision=(await ui.observe({view:"interactive"})).data.revision;
  assert.equal((await ui.act_point({revision,x:Math.round(rect.x+27),y:Math.round(rect.y+9),kind:"click"})).status,"OK");
  const at=await notes.evaluate(node=>node.selectionStart);
  assert.ok(at>0&&at<13);
  await act("Notes",{kind:"type",text:"?"});
  assert.equal(await notes.inputValue(),"zero! one two".slice(0,at)+"?"+"zero! one two".slice(at));
 }finally{await browser.close();}
});

test("a long text goes in at the caret in order, and a stop in it is told to the character and never repaired by itself",{timeout:60000},async()=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage();
  await page.route(origin+"/**",route=>route.fulfill({contentType:"text/html; charset=utf-8",body:'<main><textarea aria-label="Notes">abcd</textarea></main>'}));
  await page.goto(origin+"/notes");
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
  // Composed and decomposed Hangul, an emoji, a combining accent, in lines as somebody writes them: 10,000 code points.
  const line="\ud55c\ud83d\ude00e\u0301\u1112\u1161\u11ab".repeat(11)+"\n";
  const notes=page.locator("textarea"),text=Array.from(line.repeat(200)).slice(0,10000).join("");
  const act=async(kind,more)=>{
   const {data}=await ui.observe({view:"interactive"});
   return ui.act_ref({kind,...more,revision:data.revision,ref:data.items.find(item=>item.name==="Notes").ref});
  };
  const over=await ui.batch({steps:[{op:"act_ref",args:{kind:"type",text}},{op:"act_target",args:{kind:"fill",text:"!"}}]});
  assert.deepEqual(over,{status:"INVALID_INPUT",data:{characters:10001,most:10000,delivered:0,effect:"none"}});
  for(const kind of ["type","fill"])assert.deepEqual((await act(kind,{text:text+"!"})).data,over.data);
  assert.equal(await notes.inputValue(),"abcd");
  assert.equal((await act("press",{key:"Home"})).status,"OK");
  assert.equal((await act("press",{key:"ArrowRight"})).status,"OK");
  const typed=await act("type",{text});
  assert.equal(typed.status,"OK",JSON.stringify(typed).slice(0,600));
  assert.equal(typed.data.delivered,10000);
  assert.equal(await notes.inputValue(),"a"+text+"bcd");
  const filled=await act("fill",{text});
  assert.equal(filled.status,"OK",JSON.stringify(filled).slice(0,600));
  assert.equal(await notes.inputValue(),text);
  // The page keeps less than it was given.
  await notes.evaluate(node=>{node.value="ab";node.maxLength=4;});
  const short=await act("type",{text:"12345"});
  assert.deepEqual([short.status,short.data.field_state,short.data.field_characters],["OUTCOME_UNVERIFIED","shorter",4]);
  assert.equal(await notes.inputValue(),"ab12");
  const insert=page.keyboard.insertText.bind(page.keyboard);
  for(const lost of [false,true]){
   await notes.evaluate(node=>{node.removeAttribute("maxlength");node.value="";});
   let sends=0;
   page.keyboard.insertText=async part=>{
    sends++;
    await insert(part);
    if(lost&&sends===2)throw Error("reply lost");
    if(!lost)ui.clearClientState();
   };
   const result=await act("type",{text});
   assert.equal(result.status,lost?"OUTCOME_UNKNOWN":"PARTIAL",JSON.stringify(result).slice(0,600));
   const at=result.data.delivered??result.data.delivered_at_least;
   assert.ok(at>500&&at<=512,"a part ends between two characters as a person sees them: "+at);
   if(lost)assert.ok(result.data.delivered_at_most>at&&result.data.delivered_at_most<=1024);
   assert.equal(sends,lost?2:1);
   assert.equal(await notes.inputValue(),Array.from(text).slice(0,lost?result.data.delivered_at_most:at).join(""));
  }
 }finally{await browser.close();}
});
