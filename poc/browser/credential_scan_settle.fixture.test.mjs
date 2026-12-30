import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {protectedBrowserView,setNavigationProbe} from "./playwright_protected_view.mjs";
import {assertAnswerMatchesCause,assertNothingExposed,deniedAction,deniedRead} from "./isolation_invariants.mjs";

// C29: a registered site whose page loads a second document right after an action (a console that reloads itself into
// its final address) used to answer the action FORBIDDEN credential_isolation:"unavailable" although the click had
// navigated. The sign-in check must wait for the page to settle within its own budget, never report a refusal for it.
const heavy=(title,extra="")=>`<!doctype html><title>${title}</title><h1>${title}</h1>${extra}<main>`+
 Array.from({length:150},(_,i)=>`<section><h2>Row ${i}</h2><button>Act ${i}</button><a href="#r${i}">Open ${i}</a>`+
   Array.from({length:12},(_,j)=>`<div><span>cell ${i}.${j}</span></div>`).join("")+`</section>`).join("")+`</main>`;
async function withSite(routes,body){
 const hits=[],diagnostics=[];
 const server=http.createServer(async(request,response)=>{
  const url=new URL(request.url,"http://x");
  hits.push(url.pathname+url.search);
  const route=routes[url.pathname+url.search]??routes[url.pathname];
  if(!route){response.writeHead(404).end();return;}
  if(route.delay)await new Promise(resolve=>setTimeout(resolve,route.delay));
  response.writeHead(200,{"content-type":"text/html"});response.end(typeof route.html==="function"?route.html():route.html);
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await (await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"})).newPage();
  const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate(),registeredSite:true,onDiagnostic:event=>diagnostics.push(event)});
  await page.goto(origin+"/list");
  await body({page,ui,origin,hits,diagnostics});
 }finally{await browser.close();server.close();}
}
const reload=`<script>if(!location.search)setTimeout(()=>location.replace("/detail?r=1"),150);</script>`;
for(const [name,delay] of [["at once",0],["slowly",1500]]){
 test("C29 a click whose page loads a second document "+name+" reports the navigation, not a refusal",{timeout:60000},async()=>{
  await withSite({"/list":{html:heavy("Cases",`<a href="/detail">Case 1</a>`)},"/detail":{html:heavy("Detail",reload)},
    "/detail?r=1":{html:heavy("Detail"),delay}},async({page,ui})=>{
   const observed=await ui.observe({view:"interactive"});
   assert.equal(observed.status,"OK");
   const link=observed.data.items.find(entry=>entry.name==="Case 1"&&entry.ref);
   assert.ok(link);
   const result=await ui.act_ref({revision:observed.data.revision,ref:link.ref,kind:"click"});
   assert.notEqual(result.status,"FORBIDDEN",JSON.stringify(result));
   assert.equal(result.data?.credential_isolation,undefined,JSON.stringify(result));
   await page.waitForURL(/\/detail\?r=1$/);
   const after=await ui.observe({view:"interactive"});
   assert.equal(after.status,"OK",JSON.stringify(after).slice(0,300));
  });
 });
}

// The check itself: a document that is replaced while it is being read is read again once the new one is there. Before
// C29 the scan answered unavailable within a few hundred milliseconds in about half of these timings.
for(const [name,delay] of [["at once",0],["slowly",1200]]){
 test("C29 the sign-in check reads the new document when the page is replaced during the check ("+name+")",{timeout:90000},async()=>{
  await withSite({"/list":{html:heavy("Cases")},"/detail":{html:heavy("Detail")},"/detail?r=1":{html:heavy("Detail"),delay}},async({page,origin})=>{
   const denials=[];
   for(let at=0;at<=200;at+=20){
    await page.goto(origin+"/detail");
    const scan=protectedBrowserView(page,{overview:true,loginDominanceK:3,onLoginDominance:()=>{}});
    const replaced=new Promise(resolve=>setTimeout(()=>{page.evaluate(()=>location.replace("/detail?r=1")).catch(()=>{}).finally(resolve);},at));
    const view=await scan;
    if(view.denial)denials.push({at,denial:view.denial});
    else assert.equal(view.loginPage,false);
    await replaced;await page.waitForURL(/r=1$/);await page.waitForLoadState("load");
   }
   assert.deepEqual(denials,[]);
  });
 });
}
// A page that never settles. Its address keeps being replaced, so the sign-in check cannot finish and nothing may be read.
// Redesigned (not relaxed): the answer to such a page is one of two, depending on how many documents the main frame was
// waiting for when the check ran out of time (see isolation_invariants.mjs). Which of the two a real timing gives is not
// fixed, so the first test checks what must hold for both and ties each answer to the cause the scan journalled; the second
// pins FORBIDDEN deterministically through the navigation probe, the seam the cause is read from.
const secret="CANARY-PASSWORD-7";
const pageWords=["Row ","cell ","Act ","Churn ","CANARY-TEXT"];
const churn=`<script>setInterval(()=>history.replaceState(null,"","/churn?"+Math.random()),5);setTimeout(()=>location.replace("/churn?x"),10);</script>`;
const credential=`<p>CANARY-TEXT</p><input type="password" value="${secret}">`;
async function churnSite(body){
 const state={quiet:false};
 await withSite({"/list":{html:heavy("Cases",`<a href="/churn">Churn</a>`)},
   "/churn":{html:()=>state.quiet?heavy("Churn",`<p id="quiet">quiet</p>`):heavy("Churn",churn+credential)}},
  context=>body({...context,state}));
}
const refusedRuns=async({page,ui,hits,diagnostics,state},expected)=>{
 const observed=await ui.observe({view:"interactive"});
 const link=observed.data.items.find(entry=>entry.name==="Churn"&&entry.ref);
 const answers=[];
 const check=(kind,mark)=>{
  if(expected)assert.equal(kind,expected,JSON.stringify(diagnostics.slice(mark).filter(event=>event.kind==="isolation_denied")));
  assertAnswerMatchesCause(kind,diagnostics,mark);
 };
 // The action reached the page and says so; it is never a refusal and never a result.
 let mark=diagnostics.length;
 const clicked=await ui.act_ref({revision:observed.data.revision,ref:link.ref,kind:"click"});
 answers.push(clicked);
 check(deniedAction(clicked),mark);
 assert.match(page.url(),/\/churn/);
 assert.equal(hits.filter(path=>path==="/churn").length,1,"the click was delivered once");
 // Nothing is read from a page whose check cannot finish, and every read says that isolation is unavailable.
 mark=diagnostics.length;
 const read=await ui.observe({view:"interactive"});
 answers.push(read);
 check(deniedRead(read),mark);
 mark=diagnostics.length;
 const ready=await ui.ready({target:{surface:"page"},witnesses:[{role:"heading",name:"Never"}],wait_ms:0});
 answers.push(ready);
 check(deniedRead(ready),mark);
 // An action on a reference from the page that was left is never run on this one, and nothing is run a second time.
 mark=diagnostics.length;
 const stale=await ui.act_ref({revision:observed.data.revision,ref:link.ref,kind:"click"});
 answers.push(stale);
 assert.notEqual(stale.status,"OK",JSON.stringify(stale));
 assert.equal(stale.data?.effect,undefined,"an unverified action is not reported as dispatched: "+JSON.stringify(stale));
 assert.equal(hits.filter(path=>path==="/churn").length,1,"an uncertain action is never replayed");
 assertNothingExposed(answers,{secrets:[secret],pageWords});
 // When the document stops being replaced the same session reads normally again: no sign-in, no new browser.
 state.quiet=true;
 await page.waitForSelector("#quiet",{state:"attached"});
 await page.waitForLoadState("load");
 mark=diagnostics.length;
 const after=await ui.observe({view:"interactive"});
 assert.equal(after.status,"OK",JSON.stringify(after).slice(0,300));
 assert.ok(after.data.items.some(entry=>entry.name==="Act 0"));
 assertNothingExposed([after],{secrets:[secret]});
 assert.deepEqual(diagnostics.slice(mark).filter(event=>event.kind==="isolation_denied"),[]);
};
test("C29 a page that never settles keeps every safety invariant whichever answer the timing gives, and is read again once it settles",{timeout:150000},async()=>{
 await churnSite(context=>refusedRuns(context));
});
// FORBIDDEN is pinned: the navigation probe reports a different navigation at every call, which is a main frame that keeps
// changing documents, so even a scan that ends at its deadline can never be taken for one document being awaited.
// The other answer, STILL_LOADING, is pinned in document_loading.fixture.test.mjs with a document whose response is
// slow: a page that keeps replacing itself ends the scan by another cause and is never that answer.
test("C29 a page that never settles answers FORBIDDEN every time when the main frame keeps changing documents",{timeout:150000},async()=>{
 await churnSite(async context=>{
  let navigation=0;
  setNavigationProbe(context.page,()=>++navigation);
  await refusedRuns(context,"forbidden");
 });
});

// Security: reading the replacement document must still find a sign-in form in it.
test("C29 a page replaced by a sign-in form during the check is still recognised as a sign-in page",{timeout:90000},async()=>{
 const signIn=`<!doctype html><title>Sign in</title><form><input name="user"><input type="password" name="secret"><button>Sign in</button></form>`;
 await withSite({"/list":{html:heavy("Cases")},"/detail":{html:heavy("Detail")},"/detail?r=1":{html:signIn}},async({page,origin})=>{
  const missed=[];
  for(let at=0;at<=200;at+=20){
   await page.goto(origin+"/detail");
   const scan=protectedBrowserView(page,{overview:true,loginDominanceK:3,onLoginDominance:()=>{}});
   const replaced=new Promise(resolve=>setTimeout(()=>{page.evaluate(()=>location.replace("/detail?r=1")).catch(()=>{}).finally(resolve);},at));
   const view=await scan;
   await replaced;await page.waitForURL(/r=1$/);await page.waitForLoadState("load");
   // The scan may have finished on the old document before the replacement; once it read the new one it must see the form.
   if(!view.denial&&view.count===0&&page.url().endsWith("r=1")&&view.entries?.[0]?.frame===page.mainFrame()){
     const again=await protectedBrowserView(page,{overview:true,loginDominanceK:3,onLoginDominance:()=>{}});
     assert.equal(again.loginPage,true);
   }
   if(view.count>0&&!view.loginPage)missed.push(at);
  }
  assert.deepEqual(missed,[]);
 });
});
test("C29 an action that reaches a sign-in form preserves uncertainty without showing the page",{timeout:60000},async()=>{
 const signIn=`<!doctype html><title>Sign in</title><form><input name="user"><input type="password" name="secret"><button>Sign in</button></form>`;
 await withSite({"/list":{html:heavy("Cases",`<a href="/detail">Case 1</a>`)},"/detail":{html:heavy("Detail",reload)},"/detail?r=1":{html:signIn}},
  async({page,ui})=>{
   const observed=await ui.observe({view:"interactive"});
   const link=observed.data.items.find(entry=>entry.name==="Case 1"&&entry.ref);
   const result=await ui.act_ref({revision:observed.data.revision,ref:link.ref,kind:"click"});
   await page.waitForURL(/r=1$/);
   const after=result.status==="OK"?await ui.observe({view:"interactive"}):result;
   if(result.status==="AUTH_REQUIRED")assert.equal(result.data?.effect,"unknown");
   assert.equal(after.status,"AUTH_REQUIRED",JSON.stringify(after));
 });
});
// Deterministic: the main document keeps answering "context destroyed" for longer than the twelve quick attempts last.
test("C29 a main document that is still being replaced after the quick attempts is waited for, not refused",async()=>{
 let reads=0;
 const main={childFrames:()=>[],waitForLoadState:async()=>{}};
 const page={mainFrame:()=>main,frames:()=>[main],on:()=>{},
   locator:()=>({count:async()=>{if(reads++<30)throw Error("locator.count: Execution context was destroyed, most likely because of a navigation");return 0;},
     evaluateAll:async()=>5})};
 const view=await protectedBrowserView(page,{overview:true,loginDominanceK:3,onLoginDominance:()=>{}});
 assert.equal(view.denial,undefined,JSON.stringify(view.denial));
 assert.equal(view.loginPage,false);
 // Any other failure of the main document is still refused.
 reads=0;
 const broken={...page,locator:()=>({count:async()=>{throw Error("boom");},evaluateAll:async()=>5})};
 assert.deepEqual((await protectedBrowserView(broken,{overview:true})).denial,{status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});
});

// PoC APAC, 2026-12-24: reads of a very large document ended after 8 s as "page unresponsive", because every one of them walked
// all of it for the controls beside a credential field that was not there.
test("a document without a credential field is not walked for the controls beside one, and one with it only as far as needed",{timeout:60000},async()=>{
 const count=`<script>window.looked=0;const see=Element.prototype.checkVisibility;
  Element.prototype.checkVisibility=function(...options){window.looked++;return see.apply(this,options);};</script>`;
 const many=Array.from({length:500},(_,i)=>`<button>B ${i}</button>`).join("");
 await withSite({"/plain":{html:"<!doctype html><title>Plain</title>"+count+many},
  "/form":{html:"<!doctype html><title>Form</title>"+count+many+'<input type="password">'}},async({page,origin})=>{
  const counts=[];
  const look=async path=>{
   await page.goto(origin+path);
   const view=await protectedBrowserView(page,{overview:true,loginDominanceK:3,onLoginDominance:seen=>counts.push(seen)});
   assert.equal(view.denial,undefined);assert.equal(view.loginPage,false);
   return page.evaluate(()=>window.looked);
  };
  assert.equal(await look("/plain"),0);
  assert.equal(await look("/form"),64);
  assert.deepEqual(counts,[{credential_fields:0,outside_controls:0},{credential_fields:1,outside_controls:64}]);
 });
});

// Security: whether a loaded document has a credential field or a frame at all is asked with one walk of our own. It has to see what
// Playwright's engine sees, wherever it stands, and the page must have no say in the answer.
test("a credential field or a frame is found wherever the page puts it, and whatever the page says about itself",{timeout:60000},async()=>{
 const field='<input type="password" value="'+secret+'">',plain='<h1>Plain</h1><input type="text"><input autocomplete="username">';
 const inShadow=(html,depth)=>`<div id="host"></div><script>let at=document.getElementById("host");for(let i=0;i<${depth};i++){const root=at.attachShadow({mode:"open"});
  root.innerHTML=i===${depth}-1?${JSON.stringify(html)}:"<section><div id='next'></div></section>";at=root.getElementById("next");}</script>`;
 const liar=`<script>for(const type of [Document,Element,DocumentFragment,ShadowRoot])for(const name of ["querySelectorAll","querySelector"])if(type.prototype[name])type.prototype[name]=()=>[];
  Object.defineProperty(Element.prototype,"shadowRoot",{get:()=>null});Object.defineProperty(Document.prototype,"readyState",{get:()=>"complete"});</script>`;
 const cases=[["none",plain,0,1],["plain",plain+field,1,1],["one-time code",'<input autocomplete="one-time-code">',1,1],["new password",'<input autocomplete="new-password">',1,1],
  ["shadow tree",plain+inShadow(field,1),1,1],["three shadow trees deep",plain+inShadow(field,3),1,1],["a page that lies",liar+field,1,1],
  ["a frame",'<iframe srcdoc="<p>x</p>"></iframe>',0,2],["a field in a frame",`<iframe srcdoc='${field}'></iframe>`,1,2],["a frame in a shadow tree",inShadow('<iframe srcdoc="<p>x</p>"></iframe>',2),0,2]];
 await withSite(Object.fromEntries([["/list",{html:"<p>start</p>"}],...cases.map(([,html],i)=>["/case"+i,{html:"<!doctype html>"+html}])]),async({page,origin})=>{
  for(const [i,[name,,count,frames]] of cases.entries()){
   await page.goto(origin+"/case"+i);
   const view=await protectedBrowserView(page,{overview:true,loginDominanceK:3,onLoginDominance:()=>{}});
   assert.equal(view.denial,undefined,name);
   assert.equal(view.count,count,name);
   assert.equal(view.entries.length,frames,name);
   assert.equal(view.omitted,0,name);
   // A field that comes later is found by the next look.
   if(!count&&frames===1){
    await page.evaluate(html=>{document.body.insertAdjacentHTML("beforeend",html);},field);
    assert.equal((await protectedBrowserView(page,{overview:true})).count,1,name+", later");
   }
  }
 });
});

test("a password field inserted between the two reads counts",async()=>{
 await withSite({"/list":{html:"<p>start</p>"}},async({page,origin})=>{
  await page.goto(origin+"/list");
  const locator=page.locator.bind(page);
  let reads=0;
  page.locator=(...args)=>{
   const loc=locator(...args),count=loc.count.bind(loc);
   loc.count=async()=>{
    if(++reads===2)await page.evaluate(()=>document.body.insertAdjacentHTML("beforeend",'<input type="password">'));
    return count();
   };
   return loc;
  };
  assert.equal((await protectedBrowserView(page,{overview:true})).count,1);
 });
});
