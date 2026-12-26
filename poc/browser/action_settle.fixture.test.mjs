import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {createEffectGate} from "./effect_gate.mjs";

// Browser Harness Optimization H02: one action has one settle layer. The outcome tracker already waits for requests
// in flight and for DOM activity to go quiet; a second fixed wait after it only added latency. These tests pin both
// sides: no stacked wait, and no loss of the effects an action starts a moment after it was dispatched.
const shell=(body,script)=>"<!doctype html><meta charset=utf-8><title>settle</title><body>"+body+"<script>"+script+"</script>";
const pages={
 "/c25-spa":shell('<h1>Loading data</h1>',
  'fetch("/slow").then(response=>response.text()).then(text=>{document.querySelector("h1").textContent=text;window.renderedAt=performance.now();});'),
 "/quiet":shell('<h1>Quiet</h1><label>Name <input id="name"></label><button id="noop">Noop</button><button id="mutate">Mutate</button><ul id="out"></ul>',
  `const out=document.getElementById("out");document.getElementById("mutate").onclick=()=>{const li=document.createElement("li");li.textContent="mutated";out.append(li);};`),
 "/c26-xorigin":shell('<h1>Shell ready</h1><ul id="rows"></ul>',
  'fetch("https://api.invalid/rows").then(r=>r.text()).then(t=>{const li=document.createElement("li");li.textContent=t;document.getElementById("rows").append(li);}).catch(()=>{});'),
 "/delayed":shell('<h1>Delayed</h1><button id="late">Late request</button><label>Search <input id="search"></label><ul id="out"></ul>',
  `const out=document.getElementById("out");const add=t=>{const li=document.createElement("li");li.textContent=t;out.append(li);};
document.getElementById("late").onclick=()=>setTimeout(()=>fetch("/slow").then(r=>r.text()).then(add),250);
let timer;document.getElementById("search").addEventListener("input",()=>{clearTimeout(timer);timer=setTimeout(()=>fetch("/slow").then(r=>r.text()).then(add),300);});`),
 "/stream":shell('<h1>Stream</h1><button id="noop">Noop</button>','new EventSource("/events");'),
 "/replace":shell('<h1>Account</h1><div id="app"></div><p id="log">clicks: 0</p>',
  `let clicks=0,gen=0;const rid=()=>Math.random().toString(36).slice(2,8);
function render(){gen++;const app=document.getElementById("app");app.innerHTML="";const form=document.createElement("form");form.onsubmit=e=>e.preventDefault();
const parts=[\`<div><label for="em-\${gen}">Email address</label><input id="em-\${gen}" class="i-\${rid()}" type="email"></div>\`,
\`<div><span><button type="button" class="b-\${rid()}" data-gen="\${gen}">Save changes</button></span></div>\`,
\`<div><button type="button" class="b-\${rid()}">Cancel</button></div>\`];if(gen%2)parts.reverse();form.innerHTML=parts.join("");app.appendChild(form);
form.querySelectorAll("button").forEach(b=>{if(b.textContent==="Save changes")b.onclick=()=>{clicks++;document.getElementById("log").textContent="clicks: "+clicks+" gen: "+b.dataset.gen+" email: "+form.querySelector("input").value;};});}
window.rerender=render;render();`)
};

async function withPage(path,body,options={}){
 const server=createServer((request,response)=>{
  const route=request.url.split("?")[0];
  if(route==="/slow"){setTimeout(()=>{response.writeHead(200,{"content-type":"text/plain"});response.end("slow done");},700);return;}
  if(route==="/events"){response.writeHead(200,{"content-type":"text/event-stream"});response.write("data: 1\n\n");return;}
  if(pages[route]){response.writeHead(200,{"content-type":"text/html"});response.end(pages[route]);return;}
  response.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),...(typeof options==="function"?options(page):options)});
  await page.goto(origin+path);
  await body({page,ui,origin});
 }finally{await browser.close();server.close();}
}
const item=(observed,name)=>{
 const found=observed.data?.items?.find(entry=>entry.name===name&&entry.ref);
 assert.ok(found,"missing "+name+" in "+JSON.stringify(observed.data?.items?.map(entry=>entry.name)));
 return found;
};
const request=(observed,target,kind,extra={})=>({revision:observed.data.revision,ref:target.ref,kind,...extra});
async function timed(ui,action){
 const started=performance.now();
 const result=await ui.act_ref(action);
 return {result,total:performance.now()-started,facts:result.data?.outcome_facts??{}};
}

test("H02 an action does not stack a second settle wait on top of the outcome tracker",{timeout:60000},async()=>{
 await withPage("/quiet",async({page,ui})=>{
  // Count diagnostic waits directly. A wall-clock bound on time outside the tracker also
  // measures unrelated work, which varies under load.
  const nativeSetTimeout=globalThis.setTimeout;
  let settleTimers=0;
  globalThis.setTimeout=function(callback,delay,...rest){
   if(/settleNetwork/.test(new Error().stack??""))settleTimers++;
   return nativeSetTimeout.call(this,callback,delay,...rest);
  };
  try{
   for(let round=0;round<3;round++){
    const observed=await ui.observe({view:"interactive"});
    const fill=await timed(ui,request(observed,item(observed,"Name"),"fill",{text:"n"+round}));
    const noop=await timed(ui,request(observed,item(observed,"Noop"),"click"));
    const mutate=await timed(ui,request(observed,item(observed,"Mutate"),"click"));
    for(const [label,run] of [["fill",fill],["noop",noop],["mutate",mutate]]){
     assert.equal(run.result.status,"OK",label);
     assert.equal(typeof run.facts.waited_ms,"number",label);
    }
    assert.equal(await page.locator("#name").inputValue(),"n"+round);
    assert.equal(mutate.facts.dom_changed,true);
    assert.equal(mutate.facts.loading,false);
    assert.equal(noop.facts.dom_changed,false);
   }
  }finally{globalThis.setTimeout=nativeSetTimeout;}
  assert.equal(settleTimers,0,"an action that already carries the tracker's outcome facts ran the network settle loop again");
 });
});

test("H02 an open event stream does not hold an action for the whole settle budget",{timeout:60000},async()=>{
 await withPage("/stream",async({ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const run=await timed(ui,request(observed,item(observed,"Noop"),"click"));
  assert.equal(run.result.status,"OK");
  assert.ok(run.total<1500,"the action took "+Math.round(run.total)+" ms on a page that only holds an event stream open");
  assert.equal(run.facts.loading,false);
 });
});

test("H02 a request an action starts shortly after it was dispatched is not reported as finished",{timeout:60000},async()=>{
 await withPage("/delayed",async({page,ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const before=await page.locator("#out li").count();
  const run=await timed(ui,request(observed,item(observed,"Late request"),"click"));
  assert.equal(run.result.status,"OK");
  const after=await page.locator("#out li").count();
  // Either the action waited for the request (its effect is visible) or it reports that the page is still loading.
  assert.ok(after>before||run.facts.loading===true,JSON.stringify({before,after,facts:run.facts}));
 });
});

test("H02 a debounced fill that starts a request later is not reported as finished",{timeout:60000},async()=>{
 await withPage("/delayed",async({page,ui})=>{
  const observed=await ui.observe({view:"interactive"});
  const before=await page.locator("#out li").count();
  const run=await timed(ui,request(observed,item(observed,"Search"),"fill",{text:"alerts"}));
  assert.equal(run.result.status,"OK");
  assert.equal(run.result.data.outcome,"VALUE_CONFIRMED");
  const after=await page.locator("#out li").count();
  assert.ok(after>before||run.facts.loading===true,JSON.stringify({before,after,facts:run.facts}));
 });
});

test("H02 after the DOM is replaced every fill and click lands on the new control 20 of 20 times, and a stale reference never acts",{timeout:120000},async()=>{
 await withPage("/replace",async({page,ui})=>{
  const first=await ui.observe({view:"interactive"});
  const save=item(first,"Save changes");
  await page.evaluate(()=>window.rerender());
  const stale=await ui.act_ref(request(first,save,"click"));
  assert.equal(stale.status,"STALE_REFERENCE");
  assert.equal(await page.locator("#log").innerText(),"clicks: 0");
  let passed=0;
  for(let i=1;i<=20;i++){
   await page.evaluate(()=>window.rerender());
   const gen=await page.locator("button[data-gen]").getAttribute("data-gen");
   const observed=await ui.observe({view:"interactive"});
   const fill=await ui.act_ref(request(observed,item(observed,"Email address"),"fill",{text:"u"+i+"@ex.com"}));
   const click=await ui.act_ref(request(observed,item(observed,"Save changes"),"click"));
   const log=await page.locator("#log").innerText();
   if(fill.status==="OK"&&click.status==="OK"&&log==="clicks: "+i+" gen: "+gen+" email: u"+i+"@ex.com")passed++;
  }
  assert.equal(passed,20);
 });
});

test("C22 delayed SPA link activation proves the destination without repeating the click",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.evaluate(()=>{
   const link=document.createElement("a");
   link.href="/delayed#result";
   link.textContent="Open results";
   document.body.append(link);
   link.onclick=event=>{
    event.preventDefault();
    link.dataset.clicks=String(Number(link.dataset.clicks??0)+1);
    requestAnimationFrame(()=>history.pushState({}, "", link.href));
   };
  });
  const observed=await ui.observe({view:"interactive"});
  const result=await ui.act_ref(request(observed,item(observed,"Open results"),"click"));
  assert.equal(result.status,"OK");
  assert.ok(["destination_reached","content_ready"].includes(result.data.outcome_detail));
  assert.ok(result.data.phase_ms.url_change>=0);
  assert.equal(await page.locator("a").getAttribute("data-clicks"),"1");
 });
});

test("a link to the page already shown is not reported as reaching a destination",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.evaluate(()=>{
   for(const [name,href] of [["Open menu","#"],["This page",location.pathname]]){
    const link=document.createElement("a");
    link.href=href;
    link.textContent=name;
    link.onclick=event=>{event.preventDefault();link.dataset.clicks=String(Number(link.dataset.clicks??0)+1);};
    document.body.append(link);
   }
  });
  for(const name of ["Open menu","This page"]){
   const observed=await ui.observe({view:"interactive"});
   const result=await ui.act_ref(request(observed,item(observed,name),"click"));
   assert.notEqual(result.data?.outcome_detail,"destination_reached",name+": "+JSON.stringify(result));
   assert.equal(await page.getByText(name,{exact:true}).getAttribute("data-clicks"),"1");
  }
 });
});

test("C22 readiness distinguishes document from pending application data",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  let release;
  const held=new Promise(resolve=>{release=resolve;});
  await page.route("**/slow",async route=>{await held;await route.fulfill({body:"result"});});
  const started=page.waitForRequest("**/slow");
  await page.evaluate(()=>{
   const progress=document.createElement("div");
   progress.setAttribute("role","progressbar");
   progress.textContent="Loading";
   document.body.append(progress);
   fetch("/slow").then(response=>response.text()).then(result=>{
    progress.remove();
    document.querySelector("h1").textContent=result;
   });
  });
  try{
   await started;
   const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Quiet"}],quiet_ms:0,wait_ms:0};
   assert.equal((await ui.ready({...input,level:"document"})).data.reached_level,"document");
   const loading=await ui.ready(input);
   assert.notEqual(loading.data.state,"READY");
   assert.ok(loading.data.pending.includes("app_requests"));
  }finally{release();}
  await page.getByRole("heading",{name:"result",exact:true}).waitFor();
  const ready=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"result"}],wait_ms:2000});
  assert.equal(ready.data.reached_level,"task_semantic");
 });
});

test("C22 expanded controls, normalized names and unnamed native select options",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.locator("body").evaluate(body=>body.insertAdjacentHTML("beforeend",
   '<details><summary>More</summary><div style="overflow:auto;transform:translateX(1px)"><ul><li><a href="#catalog">\uE000 Catalog</a></li></ul></div></details>'+
   '<div><span>Edition</span><select><option value="one">First</option><optgroup label="Unavailable" disabled><option value="two">Second</option></optgroup></select></div>'));
  assert.equal((await ui.observe({view:"target",target:{role:"link",name:"Catalog"}})).status,"TARGET_NOT_FOUND");
  await page.locator("summary").click();
  await page.locator("details ul").evaluate(list=>list.insertAdjacentHTML("beforeend",
   '<li><a href="#report"><span style="font-family: Generic Icons">expand_more</span> Open Report</a></li>'));
  const interactive=await ui.observe({view:"interactive"});
  assert.ok(item(interactive,"\uE000 Catalog"));
  const target=await ui.observe({view:"target",target:{role:"link",name:"Catalog"}});
  assert.equal(target.data.items[0].name,"\uE000 Catalog");
  const ligature=await ui.observe({view:"target",target:{role:"link",name:"Open Report"}});
  assert.equal(ligature.data.items[0].name,"expand_more Open Report");
  assert.equal((await ui.observe({view:"target",target:{role:"link",name:"Open"}})).status,"TARGET_NOT_FOUND");
  const select=await ui.observe({view:"target",target:{role:"combobox",name:"Edition"}});
  assert.equal(select.status,"OK");
  const inspected=await ui.inspect_ref({revision:select.data.revision,ref:select.data.items[0].ref});
  assert.deepEqual(inspected.data.options,[
   {value:"one",label:"First",selected:true,disabled:false},
   {value:"two",label:"Second",selected:false,disabled:true}
  ]);
 });
});

test("C24 navigation and ready wait for timer-driven content while the page signals busy",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.route("**/later",route=>route.fulfill({contentType:"text/html",body:shell(
   '<h1>Shell</h1><main aria-busy="true">Loading</main>',
   `setTimeout(()=>{document.querySelector("main").remove();
     document.querySelector("h1").textContent="Complete";},500);`)}));
  const result=await ui.navigate({surface:"page",path:"/later"});
  assert.equal(result.status,"OK");
  assert.equal(result.data.outcome_detail,"content_ready");
  assert.equal(await page.locator("h1").textContent(),"Complete");

  const observed=await ui.observe({view:"interactive"});
  assert.equal(observed.status,"OK");
  const ready=await ui.ready({target:{surface:"page",path:"/later"},
   witnesses:[{role:"heading",name:"Complete"}],wait_ms:150});
  assert.equal(ready.data.state,"READY");
 });
});

test("C24 a click with an immediate update waits for its busy timer-driven render",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.locator("#mutate").evaluate(button=>{
   button.onclick=()=>{
    const heading=document.querySelector("h1");
    heading.textContent="Working";
    heading.setAttribute("aria-busy","true");
    setTimeout(()=>{
     heading.textContent="Complete";
     heading.removeAttribute("aria-busy");
    },350);
   };
  });
  const observed=await ui.observe({view:"interactive"});
  const run=await timed(ui,request(observed,item(observed,"Mutate"),"click"));
  assert.equal(run.result.status,"OK");
  assert.equal(run.facts.loading,false);
  assert.equal(await page.locator("h1").textContent(),"Complete");
 });
});

test("C24 ready withholds task readiness until an unmarked timer renders its witness",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.evaluate(()=>{
   setTimeout(()=>{document.querySelector("h1").textContent="Delayed witness";},600);
  });
  const input={target:{surface:"page"},witnesses:[{role:"heading",name:"Delayed witness"}]};
  const initial=await ui.ready({...input,wait_ms:0});
  assert.equal(initial.data.state,"PARTIAL");
  assert.ok(initial.data.pending.includes("semantic_witness"));
  const result=await ui.ready({...input,wait_ms:2500});
  assert.equal(result.data.state,"READY");
 });
});

test("C24 a click waits for an unmarked render scheduled beyond the original quiet window",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.locator("#mutate").evaluate(button=>{
   button.onclick=()=>setTimeout(()=>{document.querySelector("h1").textContent="Complete";},700);
  });
  const observed=await ui.observe({view:"interactive"});
  const run=await timed(ui,request(observed,item(observed,"Mutate"),"click"));
  assert.equal(run.result.status,"OK");
  assert.equal(run.facts.dom_changed,true);
  assert.equal(run.facts.loading,false);
  assert.equal(await page.locator("h1").textContent(),"Complete");
 });
});

test("C24 an SPA link proves its route while ready waits for its deferred data",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.evaluate(()=>{
   const link=document.createElement("a");
   link.href="/delayed";
   link.textContent="Open report";
   document.body.append(link);
   link.onclick=event=>{
    event.preventDefault();
    history.pushState({}, "",link.href);
    setTimeout(()=>fetch("/slow").then(response=>response.text()).then(text=>{
     document.querySelector("h1").textContent=text;
    }),600);
   };
  });
  const observed=await ui.observe({view:"interactive"});
  const run=await timed(ui,request(observed,item(observed,"Open report"),"click"));
  assert.equal(run.result.status,"OK");
  assert.equal(run.result.data.outcome_detail,"destination_reached");
  assert.equal(run.facts.loading,true);
  const input={target:{surface:"page",path:"/delayed"},witnesses:[{role:"heading",name:"slow done"}]};
  assert.equal((await ui.ready({...input,wait_ms:0})).data.state,"PARTIAL");
  assert.equal((await ui.ready({...input,wait_ms:3000})).data.state,"READY");
 });
});

test("C24 a submitting popup can close after dispatch and still report its evidence",async()=>{
 await withPage("/quiet",async({page,origin})=>{
  const context=page.context();
  let posts=0;
  const receiptOpened=Promise.withResolvers(),clicked=Promise.withResolvers();
  await context.route("**/consent-submit",async route=>{
   assert.equal(route.request().method(),"POST");
   posts++;
   await receiptOpened.promise;
   // The popup closes only after the click has been delivered. After the browser has acknowledged it, Playwright still asks
   // the page whether the click hit its target, and a popup that is gone by then leaves the delivery unknown; so the
   // answer that closes the popup waits for the click itself to end. (A close that arrives while the click is still being
   // delivered is a different, legitimate answer, dispatched "unknown", pinned by the key-delivery test below.)
   await clicked.promise;
   return route.fulfill({status:204});
  });
  await context.route("**/consent",route=>route.fulfill({contentType:"text/html",body:shell(
   '<h1>Consent</h1><button id="submit">Submit</button>',
   `document.querySelector("button").onclick=async()=>{
    window.open("/quiet","receipt");
    alert("Submitting");
    await fetch("/consent-submit",{method:"POST"});
    window.close();
   };`)}));
  const opened=page.waitForEvent("popup");
  await page.evaluate(()=>{window.open("/consent","consent");});
  const popup=await opened;
  await popup.waitForLoadState("domcontentloaded");
  const tabs=createNativePageRegistry(context,origin);
  popup.once("popup",receiptOpened.resolve);
  const button=await popup.$("#submit"),handles=Object.getPrototypeOf(button),click=handles.click;
  handles.click=async function(...args){await click.apply(this,args);clicked.resolve();};
  const binding=bindPlaywrightSession({page,origin,context,tabs,generic:true,publicContext:true,
   effectGate:createEffectGate(),revokeHuman:async()=>true,closeBrowser:async()=>{},
   loginTtlMs:30000,sessionTtlMs:30000});
  try{
   const popupId=tabs.find(popup).id;
   const {ui}=binding.listPages().find(entry=>entry.id===popupId);
   const observed=await ui.observe({view:"interactive"});
   const result=await ui.act_ref(request(observed,item(observed,"Submit"),"click"));
   assert.equal(posts,1);
   assert.equal(popup.isClosed(),true);
   assert.equal(result.status,"OUTCOME_UNVERIFIED");
   assert.equal(result.data.effect,"unknown");
   assert.equal(result.data.outcome_facts.dispatched,true);
   assert.equal(result.data.outcome_facts.page_closed,true);
   assert.equal(result.data.outcome_facts.loading,null);
   const receipt=tabs.list().find(entry=>entry.opener===popupId);
   assert.ok(receipt,"the submitting popup opened a receipt tab");
   assert.deepEqual(result.data.page_ids,[receipt.id]);
   assert.equal(result.data.opened_pages[0].page_id,receipt.id);
   assert.equal(result.data.dialogs[0].message,"Submitting");
  }finally{handles.click=click;await binding.dispose();}
 });
});

test("C24 an unrelated completed poll cannot confirm an earlier class mutation",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.route("**/poll",route=>route.fulfill({status:204}));
  await page.locator("#mutate").evaluate(button=>{
   button.onclick=async()=>{
    button.classList.add("pressed");
    await fetch("/poll");
    setTimeout(()=>{document.querySelector("h1").textContent="Complete";},300);
   };
  });
  const observed=await ui.observe({view:"interactive"});
  const run=await timed(ui,request(observed,item(observed,"Mutate"),"click"));
  const headingAtReturn=await page.locator("h1").textContent();
  const oldWitness=await ui.ready({target:{surface:"page"},wait_ms:100,
   witnesses:[{role:"heading",name:"Quiet"}]});
  assert.equal(run.result.status,"OK");
  assert.equal(run.facts.loading,false);
  assert.equal(headingAtReturn,"Complete");
  assert.notEqual(oldWitness.data.state,"READY");
 });
});

test("C24 the existence of a blank popup ends discovery",async()=>{
 await withPage("/quiet",async({page,origin})=>{
  await page.evaluate(()=>{
   const link=document.createElement("a");
   link.target="_blank";
   link.href="about:blank";
   link.textContent="Open blank";
   document.body.append(link);
  });
  let popup;
  page.on("popup",child=>{popup=child;});
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{
   effectGate:createEffectGate(),openedPages:()=>popup?[{id:"blank",page:popup}]:[]
  });
  const observed=await ui.observe({view:"interactive"});
  const run=await timed(ui,request(observed,item(observed,"Open blank"),"click"));
  assert.deepEqual(run.result.data.page_ids,["blank"]);
  assert.equal(run.result.data.opened_pages[0].url,undefined);
  assert.ok(run.total-run.facts.waited_ms<1500,"popup discovery should not wait for a web URL");
 });
});

test("C24 a popup that closes while a key is delivered reports a possible write, not an unavailable browser",async()=>{
 await withPage("/quiet",async({page,origin})=>{
  const context=page.context();
  await context.route("**/note-submit",route=>route.fulfill({status:204}));
  await context.route("**/note",route=>route.fulfill({contentType:"text/html",body:shell(
   '<h1>Note</h1><label>Note <input id="note"></label>',
   `document.querySelector("#note").addEventListener("keydown",event=>{
    if(event.key!=="Enter")return;
    fetch("/note-submit",{method:"POST",keepalive:true});
    window.close();
   });`)}));
  const opened=page.waitForEvent("popup");
  await page.evaluate(()=>{window.open("/note","note");});
  const popup=await opened;
  await popup.waitForLoadState("domcontentloaded");
  const tabs=createNativePageRegistry(context,origin);
  const binding=bindPlaywrightSession({page,origin,context,tabs,generic:true,publicContext:true,
   effectGate:createEffectGate(),revokeHuman:async()=>true,closeBrowser:async()=>{},
   loginTtlMs:30000,sessionTtlMs:30000});
  try{
   const popupId=tabs.find(popup).id;
   const {ui}=binding.listPages().find(entry=>entry.id===popupId);
   const observed=await ui.observe({view:"interactive"});
   const result=await ui.act_ref(request(observed,item(observed,"Note"),"press",{key:"Enter"}));
   assert.equal(popup.isClosed(),true);
   assert.equal(result.status,"OUTCOME_UNVERIFIED");
   assert.equal(result.data.effect,"unknown");
   assert.ok([true,"unknown"].includes(result.data.outcome_facts.dispatched));
   assert.equal(result.data.outcome_facts.page_closed,true);
  }finally{await binding.dispose();}
 });
});

test("C24 ready reaches its quiet window while a third-party beacon keeps firing",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.context().route("https://beacon.invalid/**",route=>route.fulfill({status:204,headers:{"access-control-allow-origin":"*"}}));
  await page.evaluate(()=>{
   let n=0;
   window.__beacon=setInterval(()=>{fetch("https://beacon.invalid/px?"+(n++),{mode:"no-cors"}).catch(()=>{});},100);
  });
  try{
   const started=performance.now();
   const result=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Quiet"}],wait_ms:2500});
   assert.equal(result.data.state,"READY");
   assert.ok(!(result.data.pending??[]).includes("quiet_window"));
   assert.ok(performance.now()-started<2000,"ready ended well before its budget");
  }finally{await page.evaluate(()=>clearInterval(window.__beacon)).catch(()=>{});}
 });
});

// C26: time this tracker already observed counts toward ready's quiet window only on a document it watched settle,
// or end on the caller's expected result, with no mutation since. Every other ready keeps its own window, because
// activity the tracker cannot see (shadow roots, frames, cross-origin requests) is only covered by that sampling.
const pauseMs=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const resultReady={target:{surface:"page"},witnesses:[{role:"heading",name:"Result shown"}],wait_ms:2500};
async function clickToExpectedResult(page,ui){
 await installExpectedClick(page,"delayed");
 const observed=await ui.observe({view:"interactive"});
 const {result}=await timed(ui,request(observed,item(observed,"Show result"),"click",{expect:c25Expect}));
 assert.equal(result.data.outcome_detail,"expected_result");
 assert.equal(result.data.outcome_facts.loading,false);
}
async function timedReady(ui,args){
 const started=performance.now();
 const result=await ui.ready(args);
 return {result,elapsed:performance.now()-started};
}
test("C26 ready after a client pause counts the quiet the tracker already saw after an expected result",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await clickToExpectedResult(page,ui);
  await pauseMs(700);
  const {result,elapsed}=await timedReady(ui,resultReady);
  assert.equal(result.data.state,"READY");
  assert.ok(elapsed<350,"ready re-waited a quiet window the tracker had already observed: "+elapsed.toFixed(0)+" ms");
 });
});
test("C26 a mutation after the expected result drops its proof even once the page is quiet again",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await clickToExpectedResult(page,ui);
  await pauseMs(700);
  await page.evaluate(()=>{document.querySelector("p").textContent="Changed later";});
  await pauseMs(600);
  const {result,elapsed}=await timedReady(ui,resultReady);
  assert.equal(result.data.state,"READY");
  assert.ok(elapsed>=380,"ready answered "+elapsed.toFixed(0)+" ms after a fresh mutation");
 });
});
test("C26 a navigation that ends on its witness while a cross-origin request is open leaves no proof",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.context().route("https://api.invalid/**",async route=>{await pauseMs(1500);
   await route.fulfill({status:200,headers:{"access-control-allow-origin":"*","content-type":"text/plain"},body:"rows"}).catch(()=>{});});
  const opened=await ui.navigate({surface:"page",path:"/c26-xorigin",expect:{path:"/c26-xorigin",witnesses:[{role:"heading",name:"Shell ready"}]}});
  assert.equal(opened.data.outcome_detail,"expected_result");
  await pauseMs(700);
  const {result,elapsed}=await timedReady(ui,{target:{surface:"page"},witnesses:[{role:"heading",name:"Shell ready"}],wait_ms:2500});
  assert.equal(result.status,"OK");
  assert.ok(elapsed>=380,"ready reused a proof taken while a request was open: "+elapsed.toFixed(0)+" ms");
 });
});
test("C26 a cross-origin request after the expected result keeps ready's own window",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.context().route("https://api.invalid/**",route=>route.fulfill({status:204,headers:{"access-control-allow-origin":"*"}}));
  await clickToExpectedResult(page,ui);
  await pauseMs(700);
  // The same-origin readiness clock ignores this request; only the all-origin clock sees it.
  await page.evaluate(()=>fetch("https://api.invalid/late").catch(()=>{}));
  const {result,elapsed}=await timedReady(ui,resultReady);
  assert.equal(result.data.state,"READY");
  assert.ok(elapsed>=300,"ready counted quiet across a later request: "+elapsed.toFixed(0)+" ms");
 });
});
test("C26 an explicit quiet_ms still waits within the ready call",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await clickToExpectedResult(page,ui);
  await pauseMs(700);
  const {result,elapsed}=await timedReady(ui,{...resultReady,quiet_ms:600});
  assert.equal(result.data.state,"READY");
  assert.ok(elapsed>=580,"explicit quiet_ms ended after "+elapsed.toFixed(0)+" ms");
 });
});
test("C26 a page this tracker never watched settle keeps its own window after a quiet spell",async()=>{
 await withPage("/quiet",async({ui})=>{
  const quiet={target:{surface:"page"},witnesses:[{role:"heading",name:"Quiet"}],wait_ms:2500};
  assert.equal((await ui.ready(quiet)).data.state,"READY");
  await pauseMs(700);
  const {result,elapsed}=await timedReady(ui,quiet);
  assert.equal(result.data.state,"READY");
  assert.ok(elapsed>=380,"ready skipped its own window on an unwatched page: "+elapsed.toFixed(0)+" ms");
 });
});
test("C26 ready during a mutation burst waits the full window after the last mutation",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await clickToExpectedResult(page,ui);
  await pauseMs(700);
  await page.evaluate(()=>{
   let n=0;const out=document.body.appendChild(document.createElement("ul"));out.id="burst";
   const tick=()=>{const li=document.createElement("li");li.textContent="row "+n;out.append(li);window.lastMutation=performance.now();
    if(++n<5)setTimeout(tick,50);};
   tick();
  });
  const {result}=await timedReady(ui,resultReady);
  const gap=await page.evaluate(()=>performance.now()-window.lastMutation);
  assert.equal(result.data.state,"READY");
  assert.equal(await page.locator("#burst li").count(),5,"ready answered before the burst ended");
  assert.ok(gap>=380,"ready answered "+gap.toFixed(0)+" ms after the last mutation");
 });
});

const c25Heading={role:"heading",name:"Result   shown"};
const c25Expect={witnesses:[c25Heading]};
async function installExpectedClick(page,mode){
 await page.setContent(shell('<h1>Quiet</h1><button>Show result</button><p></p>',`
  const mode=${JSON.stringify(mode)}, heading=document.querySelector("h1");
  if(mode==="already")heading.textContent="Result shown";
  document.querySelector("button").onclick=()=>{
   window.clicks=(window.clicks??0)+1;
   if(mode==="already"||mode==="incidental")document.querySelector("p").textContent="Clicked";
   if(mode==="delayed"||mode==="incidental")
    setTimeout(()=>{heading.textContent="Result shown";},300);
  };`));
}
for(const mode of ["delayed","incidental","already","missing"]){
 test("C25 reference click with "+mode+" result witness",async()=>{
  await withPage("/quiet",async({page,ui})=>{
   await installExpectedClick(page,mode);
   const observed=await ui.observe({view:"interactive"});
   const {result,facts}=await timed(ui,request(observed,item(observed,"Show result"),"click",{expect:c25Expect}));
   assert.equal(result.status,"OK");
   assert.equal(result.data.outcome,"DISPATCHED");
   assert.equal(await page.evaluate(()=>window.clicks),1);
   if(mode==="delayed"||mode==="incidental"){
    assert.equal(await page.locator("h1").textContent(),"Result shown");
    assert.equal(result.data.outcome_detail,"expected_result");
    assert.equal(facts.expected,true);
    assert.ok(facts.waited_ms>=280&&facts.waited_ms<650,JSON.stringify(facts));
   }else{
    const fresh=await ui.observe({view:"interactive"});
    const baseline=await timed(ui,request(fresh,item(fresh,"Show result"),"click"));
    assert.equal(result.data.outcome_detail,baseline.result.data.outcome_detail);
    assert.equal(facts.expected,false);
    assert.deepEqual(facts.unmet_witnesses,[c25Heading]);
    assert.ok(facts.waited_ms>=700&&Math.abs(facts.waited_ms-baseline.facts.waited_ms)<250,JSON.stringify(facts));
   }
  });
 });
}

test("C25 navigating to a SPA settles when the fetched data renders",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  const result=await ui.navigate({surface:"page",path:"/c25-spa",expect:{
   path:"/c25-spa",witnesses:[{role:"heading",name:"slow done"}]
  }});
  assert.equal(result.status,"OK");
  assert.equal(result.data.outcome_detail,"expected_result");
  assert.equal(result.data.outcome_facts.expected,true);
  assert.equal(await page.locator("h1").textContent(),"slow done");
  const afterRender=await page.evaluate(()=>performance.now()-window.renderedAt);
  assert.ok(afterRender<350,"settled "+afterRender+" ms after the data rendered");
 });
});

test("C25 a witness does not verify a rewritten field or repeat the write",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.setContent(shell('<h1>Quiet</h1><label>Name <input></label>',`
   document.querySelector("input").oninput=event=>{
    window.edits=(window.edits??0)+1;
    event.target.value="rewritten";
    document.querySelector("h1").textContent="Result shown";
   };`));
  const observed=await ui.observe({view:"interactive"});
  const {result,facts}=await timed(ui,request(observed,item(observed,"Name"),"fill",{text:"requested",expect:c25Expect}));
  assert.equal(result.status,"OUTCOME_UNVERIFIED");
  assert.equal(facts.expected,true);
  assert.equal(facts.value_confirmed,false);
  assert.equal(await page.evaluate(()=>window.edits),1);
 });
});

test("C25 batch act_target accepts a result witness",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await installExpectedClick(page,"delayed");
  const result=await ui.batch({steps:[
   {op:"observe",args:{view:"interactive"}},
   {op:"act_target",args:{target:{role:"button",name:"Show result"},kind:"click",expect:c25Expect}}
  ]});
  assert.equal(result.status,"OK");
  assert.equal(result.data.results[1].data.outcome_detail,"expected_result");
 });
});

test("C25 direct act_point accepts a result witness",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await installExpectedClick(page,"incidental");
  const observed=await ui.observe({view:"interactive"});
  const box=await page.getByRole("button",{name:"Show result"}).boundingBox();
  const point=await ui.act_point({kind:"click",revision:observed.data.revision,
   x:Math.round(box.x+box.width/2),y:Math.round(box.y+box.height/2),expect:c25Expect});
  assert.equal(point.status,"OK");
  assert.equal(point.data.outcome_detail,"expected_result");
  assert.equal(point.data.outcome_facts.expected,true);
 });
});

test("C25 malformed result expectations refuse before dispatch, including a later batch step",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await installExpectedClick(page,"delayed");
  const observed=await ui.observe({view:"interactive"});
  const args=request(observed,item(observed,"Show result"),"click");
  for(const expect of [{...c25Expect,extra:true},{witnesses:Array(5).fill(c25Heading)}]){
   for(const result of [
    await ui.act_ref({...args,expect}),
    await ui.act_point({kind:"click",revision:args.revision,x:10,y:10,expect}),
    await ui.navigate({surface:"page",path:"/delayed",expect}),
    await ui.batch({steps:[{op:"act_ref",args},{op:"act_target",args:{
     kind:"click",target:{role:"button",name:"Show result"},expect
    }}]})
   ])assert.equal(result.status,"INVALID_INPUT");
  }
  assert.equal(await page.evaluate(()=>window.clicks??0),0);
  assert.match(page.url(),/\/quiet$/u);
 });
});

test("C25 a witness that a style rule reveals on focus does not end the wait before the page changes",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await page.evaluate(()=>{
   const style=document.createElement("style");
   style.textContent="#c25box .reveal{display:none}#c25box:focus-within .reveal{display:block}";
   document.head.append(style);
   const box=document.createElement("div");box.id="c25box";
   box.innerHTML='<button id="c25save">Save draft</button><h2 class="reveal">Saved state</h2>';
   document.body.append(box);
   window.saves=0;
   box.querySelector("button").addEventListener("click",()=>{
    setTimeout(()=>{window.saves++;const li=document.createElement("li");li.textContent="saved";document.querySelector("#out").append(li);},300);
   });
  });
  const observed=await ui.observe({view:"interactive"});
  const {result,facts}=await timed(ui,request(observed,item(observed,"Save draft"),"click",
   {expect:{witnesses:[{role:"heading",name:"Saved state"}]}}));
  assert.equal(result.status,"OK");
  assert.equal(await page.evaluate(()=>window.saves),1,"the deferred handler ran before the result was returned");
  assert.ok(facts.waited_ms>=280,JSON.stringify(facts));
 });
});

// C27: wait and download dispatch no input of their own, but a result named in expect is still watched for, on the same
// terms as any other action: absent when the call starts, and shown only after the page changed.
// The delay runs from the moment the call has marked the page (`markedAt`), not from here: how long the call takes to get that far
// is the machine's business.
const c27Later=(page,ms)=>page.evaluate(delay=>{
 const before=window.__isocOutcome?.markedAt??null;
 const begun=setInterval(()=>{
  if((window.__isocOutcome?.markedAt??null)===before)return;
  clearInterval(begun);
  setTimeout(()=>{document.querySelector("h1").textContent="Result shown";},delay);
 },5);
},ms);
test("C27 wait reports a result witness that appears while it waits",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await installExpectedClick(page,"missing");
  const observed=await ui.observe({view:"interactive"});
  await c27Later(page,300);
  const {result,facts}=await timed(ui,request(observed,item(observed,"Show result"),"wait",{expect:c25Expect}));
  assert.equal(result.status,"OK");
  assert.equal(result.data.outcome,"VISIBLE_STABLE");
  assert.equal(result.data.outcome_detail,"expected_result");
  assert.equal(facts.expected,true);
  assert.ok(facts.waited_ms>=150&&facts.waited_ms<650,JSON.stringify(facts));
  assert.equal(await page.evaluate(()=>window.clicks),undefined);
 });
});
test("C27 wait counts a result a page timer shows after the network has gone quiet",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await installExpectedClick(page,"missing");
  const observed=await ui.observe({view:"interactive"});
  await c27Later(page,600);
  const {result,facts}=await timed(ui,request(observed,item(observed,"Show result"),"wait",{expect:c25Expect}));
  assert.equal(result.status,"OK");
  assert.equal(result.data.outcome_detail,"expected_result");
  assert.equal(facts.expected,true,JSON.stringify(facts));
 });
});
for(const mode of ["missing","already"]){
 test("C27 wait with a "+mode+" result witness reports it unmet without a long wait",async()=>{
  await withPage("/quiet",async({page,ui})=>{
   await installExpectedClick(page,mode);
   const observed=await ui.observe({view:"interactive"});
   const {result,facts,total}=await timed(ui,request(observed,item(observed,"Show result"),"wait",{expect:c25Expect}));
   assert.equal(result.status,"OK");
   assert.equal(result.data.outcome,"VISIBLE_STABLE");
   assert.equal(result.data.outcome_detail,undefined);
   assert.equal(facts.expected,false);
   assert.deepEqual(facts.unmet_witnesses,[c25Heading]);
   assert.ok(total<1500,"wait took "+total.toFixed(0)+" ms");
  });
 });
}
test("C27 wait without expect keeps its plain result",async()=>{
 await withPage("/quiet",async({page,ui})=>{
  await installExpectedClick(page,"missing");
  const observed=await ui.observe({view:"interactive"});
  const {result,total}=await timed(ui,request(observed,item(observed,"Show result"),"wait"));
  assert.equal(result.status,"OK");
  assert.equal(result.data.outcome,"VISIBLE_STABLE");
  assert.equal(result.data.outcome_facts,undefined);
  assert.ok(total<1000,"wait took "+total.toFixed(0)+" ms");
 });
});
function c27Download(showAfter){
 const calls=[];
 return {calls,options:page=>({downloadBrowserOriginal:async target=>{
  calls.push(target);
  // The transfer runs after the call has marked the page, so the delay is plain.
  if(showAfter!==null)await page.evaluate(delay=>{
   setTimeout(()=>{document.querySelector("h1").textContent="Result shown";},delay);
  },showAfter);
  return {status:"OK",data:{outcome:"DOWNLOADED",outcome_facts:{bytes:4}}};
 }})};
}
async function c27DownloadPage(page){
 await page.setContent(shell('<h1>Quiet</h1><a href="/report.txt">Owner report</a>',""));
}
for(const [label,showAfter,expected] of [["a result the page shows after the transfer",200,true],["no result",null,false]]){
 test("C27 download reports "+label,async()=>{
  const stub=c27Download(showAfter);
  await withPage("/quiet",async({page,ui})=>{
   await c27DownloadPage(page);
   const observed=await ui.observe({view:"interactive"});
   const {result,facts}=await timed(ui,request(observed,item(observed,"Owner report"),"download",{expect:c25Expect}));
   assert.equal(result.status,"OK");
   assert.equal(stub.calls.length,1,"the download ran more than once");
   assert.equal(facts.bytes,4);
   assert.equal(facts.expected,expected);
   if(expected)assert.equal(result.data.outcome_detail,"expected_result");
   else assert.deepEqual(facts.unmet_witnesses,[c25Heading]);
  },stub.options);
 });
}
test("C27 a failed download is not retried for a witness",async()=>{
 const calls=[];
 await withPage("/quiet",async({page,ui})=>{
  await c27DownloadPage(page);
  const observed=await ui.observe({view:"interactive"});
  const {result}=await timed(ui,request(observed,item(observed,"Owner report"),"download",{expect:c25Expect}));
  assert.equal(result.status,"FILE_TRANSFER_FAILED");
  assert.equal(calls.length,1);
 },()=>({downloadBrowserOriginal:async target=>{calls.push(target);return {status:"FILE_TRANSFER_FAILED"};}}));
});

for(const [delay,waitMs] of [[700,2000],[1500,2400],[null,3000],[1500,null],[1500,undefined]]){
 test("C35 click observes "+(delay??"no")+" ms result with "+(waitMs===null?"no expect":waitMs===undefined?"witnesses only":"expect.wait_ms="+waitMs),async()=>{
  await withPage("/quiet",async({page,ui})=>{
   await page.setContent(shell('<h1>Quiet</h1><button>Show result</button><p></p>',`
    document.querySelector("button").onclick=()=>{
     document.querySelector("p").textContent="Clicked";
     const delay=${JSON.stringify(delay)};
     if(delay!==null)window.resultTimer=setTimeout(()=>{document.querySelector("h1").textContent="Result shown";},delay);
    };`));
   const observed=await ui.observe({view:"interactive"});
   const {result,facts}=await timed(ui,request(observed,item(observed,"Show result"),"click",
    waitMs===null?{}:{expect:waitMs===undefined?c25Expect:{...c25Expect,wait_ms:waitMs}}));
   assert.equal(result.status,"OK");
   if(waitMs===null){
    assert.equal(facts.expected,undefined);
    assert.ok(facts.waited_ms>=700&&facts.waited_ms<1200,JSON.stringify(facts));
   }else if(waitMs===undefined){
    assert.equal(facts.expected,false);
    assert.deepEqual(facts.unmet_witnesses,[c25Heading]);
    assert.ok(facts.waited_ms>=700&&facts.waited_ms<1200,JSON.stringify(facts));
    await page.evaluate(()=>{
     clearTimeout(window.resultTimer);
     document.querySelector("p").textContent="";
    });
    const fresh=await ui.observe({view:"interactive"});
    const baseline=await timed(ui,request(fresh,item(fresh,"Show result"),"click"));
    assert.equal(baseline.result.status,"OK");
    assert.equal(baseline.facts.expected,undefined);
    assert.ok(baseline.facts.waited_ms>=700&&baseline.facts.waited_ms<1200,JSON.stringify(baseline.facts));
    assert.ok(Math.abs(facts.waited_ms-baseline.facts.waited_ms)<250,JSON.stringify(facts));
   }else if(delay===null){
    assert.equal(facts.expected,false);
    assert.ok(facts.waited_ms>=2900&&facts.waited_ms<3400,JSON.stringify(facts));
   }else{
    assert.equal(facts.expected,true,JSON.stringify(facts));
    assert.equal(result.data.outcome_detail,"expected_result");
    assert.ok(facts.waited_ms>=delay&&facts.waited_ms<delay+450,JSON.stringify(facts));
   }
  });
 });
}
