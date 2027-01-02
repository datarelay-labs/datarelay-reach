// What the tests of the Universal Browser share: a fixture application, a browser at it, and how to act on it by name.
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import {createRelayCertificate,openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";
import {readdirSync,readFileSync} from "node:fs";

// Other test files run in parallel processes and create profile directories in the same tmpfs.
// Pick the new profile whose owner marker names this process, never another test's directory.
export function ownProfile(before){
  return readdirSync("/dev/shm").find(name=>{
    if(!name.startsWith("isoc-playwright-")||before.has(name))return false;
    try{return readFileSync("/dev/shm/"+name+"/.isoc-owner","utf8").startsWith(process.pid+" ");}catch{return false;}
  });
}

export const openBinding=async options=>(await import("./playwright_binding.mjs")).openPlaywrightBinding(options);

export async function startPartner(host="127.0.0.1",credentials=null,port=0,respond=(_req,res)=>res.end("partner")){
 const {key,cert}=credentials??await createRelayCertificate();let hits=0;
 const server=https.createServer({key,cert},(req,res)=>{hits++;respond(req,res);});
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,host,resolve);});
 return {url:"https://"+host+":"+server.address().port+"/x",hits:()=>hits,close:()=>new Promise(resolve=>server.close(resolve))};
}

// One isolated browser session: relay + effect gate + Chromium context. `phase` mirrors the binding mode.
export async function openSession(app,options={}){
 // The Universal Browser relays every request of the bound destination: its request gate admits all of them.
 const gate=createEffectGate({adapter:()=>true});
 const blockedAtRelay=[];
 const failures=[];
 let phase="HUMAN";
 const relay=await openPinnedBrowserProxy({origin:app.origin,pin:app.pin,requestMode:()=>phase,
  onRequestFailure:failure=>failures.push(failure),allowRequest:request=>{
   const ok=phase==="HUMAN"||gate.allow(request);
   if(!ok)blockedAtRelay.push(request.method+" "+request.url.pathname);
   return ok;
 }});
 let browser;
 try{
  browser=await chromium.launch({headless:true,chromiumSandbox:true,proxy:relay.proxy,args:[...relay.args]});
  const context=await browser.newContext({viewport:{width:1000,height:700},serviceWorkers:"block",acceptDownloads:false});
  const page=await context.newPage();
  const verify=async()=>({authenticated:true});
  const artifacts=createSessionArtifacts({origin:app.origin,verify});
  const ui=createBrowserNavigation(page,app.origin,verify,{artifacts,effectGate:gate,
    requestFailures:()=>failures.splice(0),captureAllowed:surface=>surface==="page",...options});
  return {gate,page,ui,artifacts,blockedAtRelay,setPhase:value=>{phase=value;},
    async close(){gate.close();artifacts.close();try{await browser.close();}finally{await relay.close();}}};
 }catch(error){
  try{await browser?.close();}finally{await relay.close();}
  throw error;
 }
}

export async function find(ui,role,name){
 const seen=await ui.observe({view:"interactive"});
 assert.equal(seen.status,"OK",JSON.stringify(seen));
 const item=seen.data.items.find(entry=>entry.role===role&&entry.name===name);
 assert.ok(item?.ref,"observed "+role+" "+name+" in "+JSON.stringify(seen.data).slice(0,300));
 return {revision:seen.data.revision,ref:item.ref};
}

export const act=async(ui,role,name,kind,extra={})=>ui.act_ref({kind,...await find(ui,role,name),...extra});

export async function withUniversalBinding(app,callback,{sessionTtlMs=30000,onDiagnostic,resolveDestination,inspectViewer,nativeCertificateException,registeredSite=false}={}){
 let binding,viewer;
 try{
  binding=await openBinding({origin:app.origin,pin:app.pin,connectAddress:resolveDestination?undefined:new URL(app.origin).hostname,
   generic:true,registeredSite,allowRequest:()=>false,loginTtlMs:30000,sessionTtlMs,onDiagnostic,resolveDestination,nativeCertificateException,
   attachHuman:async input=>{
    viewer=input;
    inspectViewer?.();
    await input.page.waitForLoadState("domcontentloaded");
    return {revoke:async()=>true,close:async()=>{}};
   }});
  await callback(binding,viewer);
 }finally{await binding?.dispose();}
}
