// Credential-free UB11 pre-login probe.
// Usage: node native_transport_probe.mjs <origin> <pin> <mode> [runs] [timeoutMs]
import {pathToFileURL} from "node:url";
import {settings} from "./target_settings.mjs";

const modes=new Set(["native","h2","h1","relay","tunnel"]);

export function upstreamEvidence(status,url,headers){
 const raw=Object.entries(headers).find(([name])=>name.toLowerCase()==="cf-ray")?.[1];
 const ray=typeof raw==="string"&&/^[a-f\d]{1,64}(?:-[a-z]{3})?$/iu.test(raw)?raw:null;
 return {status,path:new URL(url).pathname,cf_ray:ray,colo:ray?.match(/-([a-z]{3})$/iu)?.[1].toUpperCase()??null};
}

export function classifyRun({input_ms,upstream}){
 if(upstream.length)return "UPSTREAM_5XX";
 return Number.isFinite(input_ms)?"PASS":"FAIL_OTHER";
}

function median(values){
 const sorted=[...values].sort((a,b)=>a-b);
 if(!sorted.length)return null;
 return (sorted[Math.floor((sorted.length-1)/2)]+sorted[Math.floor(sorted.length/2)])/2;
}

export function summarizeRuns(runs){
 const counts={PASS:0,UPSTREAM_5XX:0,FAIL_OTHER:0};
 for(const {result} of runs)counts[result]++;
 const times=runs.filter(run=>run.result==="PASS").map(run=>run.input_ms);
 return {counts,pass_input_ms:{median:median(times),min:times.length?Math.min(...times):null,
   max:times.length?Math.max(...times):null},median_connections:median(runs.map(run=>run.connections))};
}

async function setup(origin,pin,mode){
 if(mode==="relay"){
   const {openPinnedBrowserProxy}=await import("./pinned_browser_proxy.mjs");
   return openPinnedBrowserProxy({origin,pin,universal:true,allowRequest:()=>true});
 }
 if(mode==="tunnel"){
   const {openNativeTunnelProxy}=await import("./native_tunnel_proxy.mjs");
   return openNativeTunnelProxy({origin,pin});
 }
 return {args:mode==="native"?[]:mode==="h2"?["--disable-quic"]:["--disable-quic","--disable-http2"]};
}

async function once(chromium,origin,pin,mode,run,timeout){
 const out={mode,run,requests:0,protocols:{},connections:0,input_ms:null,upstream:[]};
 const connections=new Set();
 let context,cfg;
 try{
   cfg=await setup(origin,pin,mode);
   context=await chromium.launchPersistentContext("",{chromiumSandbox:true,args:[...cfg.args],proxy:cfg.proxy,
     viewport:{width:1280,height:720},serviceWorkers:"block"});
   const page=context.pages()[0]??await context.newPage();
   const cdp=await context.newCDPSession(page);
   await cdp.send("Network.enable");
   cdp.on("Network.requestWillBeSent",()=>out.requests++);
   cdp.on("Network.responseReceived",({response})=>{
     const protocol=response.protocol||"unknown";
     out.protocols[protocol]=(out.protocols[protocol]??0)+1;
     if(response.connectionId&&!response.fromDiskCache)connections.add(response.connectionId);
     if(response.status>=500)out.upstream.push(upstreamEvidence(response.status,response.url,response.headers));
   });
   const start=performance.now();
   await page.goto(origin+"/",{waitUntil:"commit",timeout});
   const input=page.locator('input:visible:is(:not([type]),[type="text"],[type="email"],[type="password"])').first();
   await input.waitFor({state:"visible",timeout:Math.max(1,timeout-(performance.now()-start))});
   out.input_ms=Math.round(performance.now()-start);
 }catch{
   // Playwright error strings can contain full URLs and page content.
 }finally{
   await context?.close().catch(()=>{});
   await cfg?.close?.().catch(()=>{});
 }
 out.connections=connections.size;
 return {...out,result:classifyRun(out)};
}

async function main(){
 const [, , rawOrigin,pin,mode,runsArg="1",timeoutArg="45000"]=process.argv;
 const runs=Number(runsArg),timeout=Number(timeoutArg);
 const {origin}=settings(rawOrigin,pin);
 if(!pin||!modes.has(mode)||!Number.isSafeInteger(runs)||runs<1||
    !Number.isSafeInteger(timeout)||timeout<1)throw Error("Invalid probe configuration");
 const {chromium}=await import("playwright");
 const results=[];
 for(let run=1;run<=runs;run++){
   const result=await once(chromium,origin,pin,mode,run,timeout);
   results.push(result);
   console.log(JSON.stringify(result));
 }
 console.log(JSON.stringify({mode,summary:summarizeRuns(results)}));
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)
 main().catch(()=>{console.error("Native transport probe could not start");process.exitCode=1;});
