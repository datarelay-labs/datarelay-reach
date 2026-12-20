import assert from "node:assert/strict";
import {createServer} from "node:http";
import {once} from "node:events";
import {chromium} from "playwright";
import {createRequire} from "node:module";
import {createBrowserMcpServer} from "../../mcp/browser_mcp_server.mjs";
import {latencyStats} from "../bench_stats.mjs";
import {createEffectGate} from "../effect_gate.mjs";
import {createBrowserNavigation} from "../playwright_navigation.mjs";
import {createSessionArtifacts} from "../session_artifacts.mjs";

const require=createRequire(new URL("../../mcp/package.json",import.meta.url));
const {Client}=require("@modelcontextprotocol/sdk/client/index.js");
const {InMemoryTransport}=require("@modelcontextprotocol/sdk/inMemory.js");

const runs=Number(process.argv[2]??20);
if(!Number.isSafeInteger(runs)||runs<1||process.argv.length>3)
 throw Error("Usage: node poc/browser/bench/native-baseline.mjs [runs]");

const fixture=createServer((_req,res)=>{
 res.writeHead(200,{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store"});
 res.end(`<!doctype html><title>Fixture</title><h1>Status</h1><button>Show result</button>
 <script>document.querySelector("button").onclick=()=>{document.querySelector("h1").textContent="Result shown"}</script>`);
});
fixture.listen(0,"127.0.0.1");
await once(fixture,"listening");
const origin="http://127.0.0.1:"+fixture.address().port;
const target={role:"button",name:"Show result"},witness={role:"heading",name:"Result shown"};
const observe={view:"interactive"}, ready={target:{surface:"page",path:"/"},witnesses:[witness],wait_ms:5000};
const navigate={surface:"page",path:"/"};
const navExpect={witnesses:[{role:"heading",name:"Status"}]},actExpect={witnesses:[witness]};
const capture={kind:"viewport"};
const verify=async()=>({authenticated:true});
let browser,client,server,artifacts;
try{
 browser=await chromium.launch({headless:true,chromiumSandbox:true});
 const settings={viewport:{width:1280,height:720},serviceWorkers:"block"};
 const raw=await browser.newPage(settings);
 const reached=await browser.newPage(settings);
 for(const page of [raw,reached])await page.route("**/*",route=>
   new URL(route.request().url()).origin===origin?route.continue():route.abort());
 artifacts=createSessionArtifacts({origin,verify});
 const ui=createBrowserNavigation(reached,origin,verify,{artifacts,effectGate:createEffectGate(),captureAllowed:()=>true});
 ({server}=createBrowserMcpServer({}, {browserControlAvailable:()=>true,browserUi:ui}));
 const [ct,st]=InMemoryTransport.createLinkedPair();
 client=new Client({name:"reach-fixture-benchmark",version:"1"});
 await server.connect(st);
 await client.connect(ct);
 const operationSamples=new Map();
 function record(scenario,op,total,phases){
   const key=scenario+"/"+op;
   if(!operationSamples.has(key))operationSamples.set(key,{total:[],phases:new Map()});
   const group=operationSamples.get(key);
   group.total.push(total);
   for(const [phase,ms] of Object.entries(phases??{})){
     if(!group.phases.has(phase))group.phases.set(phase,[]);
     group.phases.get(phase).push(ms);
   }
 }
 let scenario,paused=0;
 // A model client takes time to read one answer before it sends the next call. This scenario pauses between calls
 // and leaves the pauses out of its sample, so it measures the tool calls a real client waits on.
 const clientPauseMs=1000;
 const pause=async()=>{const start=performance.now();await new Promise(resolve=>setTimeout(resolve,clientPauseMs));
   paused+=performance.now()-start;};
 const call=async(op,args)=>{
   const start=performance.now();
   const response=await client.callTool({name:"browser_"+op,arguments:args});
   const elapsed=performance.now()-start;
   const result=JSON.parse(response.content.find(item=>item.type==="text").text);
   assert.equal(result.status,"OK",JSON.stringify(result).slice(0,500));
   record(scenario,op,elapsed,response._meta?.phase_ms);
   for(const step of result.data?.results??[])
     record(scenario,"step/"+step.op,step.phase_ms?.browser_dispatch??null,step.phase_ms);
   return result.data;
 };
 const rawOp=async(op,run)=>{
   const start=performance.now();
   const result=await run();
   record("playwright",op,performance.now()-start);
   return result;
 };
 const strategies={
   playwright:async()=>{
     await rawOp("navigate",()=>raw.goto(origin+"/",{waitUntil:"domcontentloaded"}));
     const button=raw.getByRole(target.role,{name:target.name,exact:true});
     const tree=await rawOp("observe",async()=>{
       await button.waitFor();
       return raw.locator("body").ariaSnapshot();
     });
     assert.match(tree,/button "Show result"/);
     await rawOp("act",()=>button.click());
     await rawOp("ready",()=>raw.getByRole(witness.role,{name:witness.name,exact:true}).waitFor());
     assert.ok((await rawOp("capture",()=>raw.screenshot({type:"png",animations:"disabled"}))).length);
   },
   ...Object.fromEntries([false,true].map(expected=>[expected?"reach_individual_expect":"reach_individual",async()=>{
     const opened=await call("navigate",expected?{...navigate,expect:navExpect}:navigate);
     if(expected)assert.equal(opened.outcome_detail,"expected_result");
     const projection=await call("observe",observe);
     const control=projection.items.find(item=>item.role===target.role&&item.name===target.name);
     assert.ok(control?.ref);
     const acted=await call("act_ref",{kind:"click",revision:projection.revision,ref:control.ref,
       ...(expected?{expect:actExpect}:{})});
     if(expected)assert.equal(acted.outcome_detail,"expected_result");
     assert.equal((await call("ready",ready)).state,"READY");
     assert.ok((await call("capture",capture)).id);
   }])),
   reach_individual_client_pause:async()=>{
     assert.equal((await call("navigate",{...navigate,expect:navExpect})).outcome_detail,"expected_result");
     await pause();
     const projection=await call("observe",observe);
     const control=projection.items.find(item=>item.role===target.role&&item.name===target.name);
     assert.ok(control?.ref);
     await pause();
     assert.equal((await call("act_ref",{kind:"click",revision:projection.revision,ref:control.ref,expect:actExpect}))
       .outcome_detail,"expected_result");
     await pause();
     assert.equal((await call("ready",ready)).state,"READY");
     await pause();
     assert.ok((await call("capture",capture)).id);
   },
   ...Object.fromEntries([false,true].map(expected=>[expected?"reach_batch_expect":"reach_batch",async()=>{
     const opened=await call("navigate",expected?{...navigate,expect:navExpect}:navigate);
     if(expected)assert.equal(opened.outcome_detail,"expected_result");
     const result=await call("batch",{steps:[
       {op:"observe",args:observe},
       {op:"act_target",args:{target,kind:"click",...(expected?{expect:actExpect}:{})}},
       {op:"ready",args:ready},
       {op:"capture",args:capture}
     ]});
     assert.equal(result.complete,true,JSON.stringify(result).slice(0,600));
     if(expected)assert.equal(result.results[1].data.outcome_detail,"expected_result");
     assert.equal(result.results[2].data.state,"READY");
     assert.ok(result.results[3].data.id);
   }]))
 };
 const samples=Object.fromEntries(Object.keys(strategies).map(name=>[name,[]]));
 const methods=Object.entries(strategies);
 // Rotate the execution order. Keep browser launch, MCP initialization and cleanup outside the samples.
 for(let run=0;run<runs;run++){
   for(let offset=0;offset<methods.length;offset++){
     const [name,execute]=methods[(run+offset)%methods.length];
     scenario=name;
     paused=0;
     const start=performance.now();
     await execute();
     samples[name].push(performance.now()-start-paused);
     artifacts.clear();
   }
 }
 const calls={playwright:0,reach_individual:5,reach_batch:2,reach_individual_expect:5,reach_batch_expect:2,
   reach_individual_client_pause:5};
 console.table(Object.entries(samples).map(([scenario,times])=>{
   const {count,p50,p95}=latencyStats(times);
   return {scenario,count,mcp_calls:calls[scenario],p50_ms:p50.toFixed(1),p95_ms:p95.toFixed(1)};
 }));
 console.table([...operationSamples].map(([operation,{total}])=>{
   const {count,p50,p95}=latencyStats(total.filter(ms=>ms!==null));
   return {operation,count,p50_ms:p50?.toFixed(1),p95_ms:p95?.toFixed(1)};
 }));
 console.table([...operationSamples].flatMap(([operation,{phases}])=>[...phases].map(([phase,times])=>({
   operation,phase,count:times.length,p50_ms:latencyStats(times).p50.toFixed(1)
 }))));
}finally{
 await client?.close();
 await server?.close();
 artifacts?.close();
 await browser?.close();
 fixture.close();
}
