// Real Chromium layout check for the native login viewer: the target site's screen takes almost the whole window
// and the top bar carries only the target address, the connection state and Return control. Synthetic loopback only.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

async function viewerFixture(t,{width,height,siteOrigin="https://docs.example",isMobile=false,deviceScaleFactor=1,hasTouch=false,generic=false}){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 const clicks=[];
 let produceFrame,handbacks=0;
 const browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
 t.after(async()=>{controller.abort();await browser.close();await new Promise(resolve=>{server.closeAllConnections();server.close(resolve);});});
 // A real 640x480 JPEG for the fake screencast.
 const source=await browser.newPage({viewport:{width:640,height:480}});
 await source.setContent('<body style="margin:0;background:#2a6">sign-in</body>');
 const jpeg=await source.screenshot({type:"jpeg"});
 await source.close();
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 const origin="https://127.0.0.1:"+server.address().port;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
 app.use("/native-login",channel.router);
 const page={viewportSize:()=>({width:640,height:480}),screencast:{start:async({onFrame})=>{
   produceFrame=()=>onFrame({data:jpeg,viewportWidth:640,viewportHeight:480});
  },stop:async()=>{}},
  mouse:{click:async(x,y)=>{clicks.push([x,y]);},wheel:async()=>{}},keyboard:{press:async()=>{},type:async()=>{}}};
 const entries=[{id:"first",page,origin:siteOrigin},{id:"second",page:{},origin:worstOrigin}];
 const tabs=generic?{list:()=>entries,find:p=>entries.find(e=>e.page===p),get:id=>entries.find(e=>e.id===id),subscribe:()=>()=>{}}:null;
 const lease=channel.attach({page,generic,tabs,owner:"owner-a",signal:controller.signal,returnControl:async()=>{handbacks++;return true;},
  ...(siteOrigin?{origin:siteOrigin}:{})});
 const context=await browser.newContext({serviceWorkers:"block",isMobile,deviceScaleFactor,hasTouch,viewport:{width,height}});
 await context.addCookies([{name:"owner",value:"owner-a",url:origin}]);
 const view=await context.newPage();
 await view.goto(origin+"/native-login/"+lease.id+"/");
 await view.getByText("Viewer connected. Waiting for the first sign-in image\u2026",{exact:true}).waitFor();
 produceFrame();
 await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:10000});
 await view.waitForFunction(()=>document.getElementById("screen").style.width!=="","",{timeout:10000});
 return {view,clicks,handbacks:()=>handbacks};
}

const box=(view,selector)=>view.locator(selector).boundingBox();

test("the top bar shows only the target address, the connection state and Return control",{timeout:40000},async t=>{
 const {view}=await viewerFixture(t,{width:1280,height:800});
 const bar=await box(view,"#bar");
 assert.ok(bar.y<=1&&bar.height<=64,"a slim bar: "+JSON.stringify(bar));
 assert.equal(await view.locator("#target").innerText(),"https://docs.example");
 for(const selector of ["#target","#readiness","#return"]){
  const inside=await view.locator(selector).evaluate(element=>!!element.closest("#bar"));
  assert.equal(inside,true,selector+" belongs to the bar");
 }
 for(const selector of ["#screen","#input","#capture","#cancel","#text"]){
  const inside=await view.locator(selector).evaluate(element=>!!element.closest("#bar"));
  assert.equal(inside,false,selector+" stays out of the bar");
 }
 assert.equal(await view.getByRole("button",{name:"Return control"}).count(),1);
 assert.equal(await view.locator("#bar").getByRole("paragraph").count(),0);
});

test("the target screen fills the window below the bar without page scrolling",{timeout:40000},async t=>{
 const {view,clicks}=await viewerFixture(t,{width:1280,height:800});
 const screen=await box(view,"#screen"),bar=await box(view,"#bar");
 assert.ok(screen.y>=bar.y+bar.height-1,"the screen starts below the bar");
 assert.ok(screen.height>=800*0.8,"landscape window: the 4:3 screen uses the available height, got "+screen.height);
 assert.ok(Math.abs(screen.width/screen.height-640/480)<0.02,"the frame keeps its aspect ratio");
 const scroll=await view.evaluate(()=>({scroll:document.scrollingElement.scrollHeight,inner:innerHeight,width:document.scrollingElement.scrollWidth,innerW:innerWidth}));
 assert.ok(scroll.scroll<=scroll.inner&&scroll.width<=scroll.innerW,"no page scrolling: "+JSON.stringify(scroll));
 // Pointer mapping still follows the frame box.
 await view.locator("#screen").click({position:{x:screen.width/2,y:screen.height/2}});
 await view.waitForFunction(()=>true);
 await view.waitForTimeout(300);
 assert.ok(clicks.length>=1&&Math.abs(clicks[0][0]-320)<=2&&Math.abs(clicks[0][1]-240)<=2,JSON.stringify(clicks));
});

test("a narrow window uses its whole width for the target screen",{timeout:40000},async t=>{
 const {view}=await viewerFixture(t,{width:600,height:900});
 const screen=await box(view,"#screen");
 assert.ok(screen.width>=600*0.95,"portrait window: the screen uses the full width, got "+screen.width);
 const scroll=await view.evaluate(()=>document.scrollingElement.scrollWidth<=innerWidth);
 assert.equal(scroll,true);
});

test("the viewer keeps working after the window is resized",{timeout:40000},async t=>{
 const {view}=await viewerFixture(t,{width:1280,height:800});
 await view.setViewportSize({width:900,height:500});
 await view.waitForFunction(()=>{
  const image=document.getElementById("screen").getBoundingClientRect(),bar=document.getElementById("bar").getBoundingClientRect();
  return image.bottom<=innerHeight+1&&image.top>=bar.bottom-1;
 },null,{timeout:5000});
 const screen=await box(view,"#screen");
 assert.ok(screen.height>=500*0.7,"the resized screen still uses most of the height, got "+screen.height);
});

test("generic sign-in keeps the readiness and the guidance on one line on a desktop window",{timeout:40000},async t=>{
 const {view}=await viewerFixture(t,{width:1280,height:800,generic:true});
 const line=await view.evaluate(()=>{
  document.getElementById("ready-text").textContent="The approved page is loaded. Complete any sign-in before returning control.";
  const row=document.getElementById("readiness");
  return {fits:row.scrollHeight<=row.clientHeight,
   guidance:row.contains(document.getElementById("guidance")),stage:document.getElementById("stage").getBoundingClientRect().y};
 });
 assert.deepEqual({fits:line.fits,guidance:line.guidance},{fits:true,guidance:true},JSON.stringify(line));
 assert.ok(line.stage<=72,"the guidance takes one short line: "+JSON.stringify(line));
});

// The fixture also shows the tab chooser row.
for(const [width,height,start,least] of [[393,660,200,300],[393,390,170,170],[360,360,170,140]]){
 test(`generic sign-in leaves the target screen room at ${width}x${height}`,{timeout:40000},async t=>{
  const {view}=await viewerFixture(t,{width,height,generic:true,isMobile:true,deviceScaleFactor:2,hasTouch:true});
  const got=await view.evaluate(()=>{
   const rect=s=>document.querySelector(s).getBoundingClientRect(),stage=rect("#stage");
   return {start:stage.y,height:stage.height,title:document.querySelector("#bar h1").textContent,titleWidth:rect("#bar h1").width,
    inside:["#return","#text","#cancel"].every(s=>rect(s).left>=0&&rect(s).right<=innerWidth&&rect(s).bottom<=innerHeight+1),
    fits:document.documentElement.scrollWidth<=innerWidth};
  });
  console.log("room",width,height,JSON.stringify(got));
  assert.ok(got.start<=start&&got.height>=least,JSON.stringify(got));
  assert.deepEqual([got.title,got.inside,got.fits,got.titleWidth<=1],["DataRelay Reach \u00b7 Browser sign-in",true,true,true]);
 });
}

const shortOrigin="https://docs.example";
const longOrigin="https://very-long-subdomain-name.regional-department.example-organization.internal.example.com:8443";
const worstOrigin="https://"+Array(4).fill("a".repeat(62)).join(".");
for(const width of [320,360,390,430,1280]){
 for(const [kind,siteOrigin] of Object.entries({short:shortOrigin,long:longOrigin,worst:worstOrigin,...(width===390?{generic:longOrigin}:{})})){
  test(`viewer at ${width}px with ${kind} origin`,{timeout:40000},async t=>{
   const mobile=width<=560,generic=kind==="generic";
   const {view,handbacks}=await viewerFixture(t,{width,height:850,siteOrigin,generic,isMobile:mobile,deviceScaleFactor:mobile?2:1,hasTouch:mobile});
   if(generic)await view.locator("#tab-choices select").waitFor();
   const chip=view.locator(generic?"#tab-origin":"#target"),toggle=view.locator("#address-toggle");
   const fits=async()=>assert.ok(await view.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth));
   // A long address gives way in its middle; opened, all of it is there.
   const clipped=()=>chip.evaluate(e=>{const start=e.firstElementChild;return getComputedStyle(e).position!=="absolute"&&(e.scrollWidth>e.clientWidth||start.scrollWidth>start.clientWidth);});
   await fits();
   assert.equal(await chip.textContent(),siteOrigin);
   assert.equal(await chip.getAttribute("title"),siteOrigin);
   assert.equal(await clipped(),kind!=="short");
   assert.equal(await toggle.isVisible(),kind!=="short");
   if(kind==="short")assert.equal(await chip.innerText(),siteOrigin);
   else {
    await toggle.click();
    assert.equal(await toggle.getAttribute("aria-expanded"),"true");
    assert.equal(await clipped(),false);
    assert.equal(await chip.evaluate(e=>{const r=e.getBoundingClientRect();return e.scrollWidth<=e.clientWidth&&e.scrollHeight<=e.clientHeight&&r.left>=0&&r.right<=innerWidth;}),true,"all of it is shown inside the window");
    assert.equal(await chip.textContent(),siteOrigin);
    await fits();
    await toggle.click();
    assert.equal(await toggle.getAttribute("aria-expanded"),"false");
    assert.equal(await clipped(),true);
   }
   await view.locator("#return:enabled").waitFor();
   const button=await box(view,"#return");
   assert.ok(button.x>=0&&button.x+button.width<=width&&button.y>=0&&button.y+button.height<=850,JSON.stringify(button));
   if(mobile)assert.ok(button.height>=44);
   await Promise.all([view.waitForResponse(r=>r.url().endsWith("/return")),view.mouse.click(button.x+button.width/2,button.y+button.height/2)]);
   assert.equal(handbacks(),1);
  });
 }
}

test("the disclosure follows actual clipping across the mobile breakpoint",async t=>{
 // Whole on a laptop, too long for a phone.
 const siteOrigin="https://regional-dept.example-org.example";
 const {view}=await viewerFixture(t,{width:390,height:850,siteOrigin});
 const toggle=view.locator("#address-toggle");
 await toggle.click();
 await view.setViewportSize({width:1280,height:850});
 await toggle.waitFor({state:"hidden"});
 assert.equal(await toggle.getAttribute("aria-expanded"),"false");
 assert.equal(await view.locator("#target").textContent(),siteOrigin);
 await view.setViewportSize({width:390,height:850});
 await toggle.waitFor();
 assert.equal(await toggle.getAttribute("aria-expanded"),"false");
});

for(const width of [360,1280]){
 test(`Reach brand and cancellation notice at ${width}px`,async t=>{
  const {view}=await viewerFixture(t,{width,height:850,generic:true,siteOrigin:longOrigin,isMobile:width===360});
  await view.locator("#tabs").waitFor();
  assert.ok(await view.locator("#brand svg").isVisible());
  assert.ok(await view.locator("#bar").evaluate(bar=>bar.scrollWidth<=bar.clientWidth&&bar.getBoundingClientRect().right<=innerWidth));
  if(width===1280)await view.locator("#more").click();
  await view.locator("#cancel").click();
  assert.equal(await view.locator("#notice").isVisible(),false,"it is asked once first");
  await view.locator("#ending-cancel").click();
  await view.locator("#notice").waitFor();
  assert.ok(await view.locator("#notice svg").isVisible());
  const line=await view.locator("#address-warning").innerText();
  assert.ok(line.includes(new URL(view.url()).host));
  assert.match(line,/address bar.*logo alone/);
 });
}
