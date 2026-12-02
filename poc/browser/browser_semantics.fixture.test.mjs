import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";

const origin="https://fixture.invalid";
const document=`<main><h1>Event overview</h1>
<table><thead><tr><th>Severity</th></tr></thead><tbody><tr><td>Info</td></tr></tbody></table>
<button>Duplicate</button><button>Duplicate</button><button hidden>Invisible marker</button>
<input aria-label="Search" value="synthetic-form-secret">
<a href="https://elsewhere.invalid/?token=fixture">Related details</a></main>`;

test("pinned Chromium provides scoped semantic observations and exact ephemeral references",{timeout:30000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   await context.route(origin+"/**",route=>route.fulfill({contentType:"text/html",body:document}));
   const page=await context.newPage(),foreign=await context.newPage();
   let authenticated=true,proofs=0;
   const verify=async()=>{proofs++;return {authenticated};};
   const ui=createBrowserNavigation(page,origin,verify),other=createBrowserNavigation(foreign,origin,verify);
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
   const json=JSON.stringify(view);
   assert.doesNotMatch(json,/synthetic-form-secret|Invisible marker|elsewhere\.invalid|aria-ref|e[0-9]+":/u);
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
   assert.deepEqual(await other.inspect_ref({revision,ref}),{status:"STALE_REFERENCE"});
   await page.getByRole("button",{name:"Duplicate"}).first().evaluate(element=>element.remove());
   assert.deepEqual(await ui.inspect_ref({revision,ref}),{status:"STALE_REFERENCE"});
   assert.equal((await ui.inspect_ref({revision,ref:buttons[1].ref})).status,"OK");
   await page.goto(origin+"/home");
   assert.deepEqual(await ui.inspect_ref({revision,ref:buttons[1].ref}),{status:"STALE_REFERENCE"});
   const next=await ui.observe({view:"interactive"});
   assert.equal(next.status,"OK");
   assert.ok(next.data.items[0]?.ref,"main document references are rebuilt after reload");
   await page.locator("main").evaluate(element=>element.insertAdjacentHTML("beforeend",'<iframe srcdoc="<h1>Foreign frame</h1>"></iframe>'));
   assert.deepEqual(await ui.inspect_ref({revision:next.data.revision,ref:next.data.items[0].ref}),{status:"FORBIDDEN"});
   await page.locator("iframe").evaluate(element=>element.remove());
   await page.locator("main").evaluate(element=>element.insertAdjacentHTML("beforeend",'<input type="password" value="reviewed secret">'));
   assert.deepEqual(await ui.inspect_ref({revision:next.data.revision,ref:next.data.items[0].ref}),{status:"FORBIDDEN"});
   assert.deepEqual(await ui.observe({view:"compact"}),{status:"FORBIDDEN"});
   authenticated=false;
   assert.deepEqual(await ui.observe({view:"compact"}),{status:"AUTH_REQUIRED"});
   t.diagnostic(JSON.stringify({legacy_ms:legacyMs,observe_ms:observeMs,resolve_ms:resolveMs,
     legacy_bytes:Buffer.byteLength(JSON.stringify(legacy)),observe_bytes:Buffer.byteLength(json),observed_nodes:items.length,
     fixture_identity_checks:proofs}));
   await context.close();
   assert.equal(browser.contexts().length,0);
 }finally{await browser.close();}
});
