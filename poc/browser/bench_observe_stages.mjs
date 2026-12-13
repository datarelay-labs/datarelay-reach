// D3: where does an observation spend its time? Runs each observe view N times on the dense fixture page and attributes the
// time of every browser call to a stage by the call itself (what it reads), not by estimate. No product code is instrumented:
// the Playwright calls are wrapped for the measurement only.
//   node bench_observe_stages.mjs [N] [out.json]
// Stages: credential_scan (the isolation scan every observation starts and ends with), credential_geometry (field boxes),
// ax_snapshot, handle_resolution, element_reads (per-control reads), other. Reads run concurrently, so the sum of call
// times can exceed the wall time; both are reported, with the call count.
import {writeFile} from "node:fs/promises";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {latencyStats} from "./bench_stats.mjs";
import {denseOrigin,denseObservationHtml} from "./observe_fixture_page.mjs";

const N=Number(process.argv[2]??20),OUT=process.argv[3];
// FILLER=<inert nodes> and DENSE_THRESHOLD=<dom nodes above which the viewport-scoped path is used> change the fixture and the path under test.
const FILLER=Number(process.env.FILLER??6000),BELOW=Number(process.env.BELOW??0),DENSE_THRESHOLD=process.env.DENSE_THRESHOLD===undefined?undefined:Number(process.env.DENSE_THRESHOLD);
const stages=new Map();
let recording=false;
const stage=(name)=>{let entry=stages.get(name);if(!entry)stages.set(name,entry={calls:0,ms:0});return entry;};
// The function a call evaluates names what it reads. Names seen in the product: credentialGeometry (field boxes), the
// protected-view readers (the isolation scan) and the per-control readers of playwright_semantics.
const functionNames=new Map();
function classify(kind,args){
 const fn=typeof args[0]==="function"?args[0].name||"(anonymous)":"(none)";
 let label;
 if(kind==="ariaSnapshotJSON")label="ax_snapshot";
 else if(kind==="elementHandle")label="handle_resolution";
 else if(fn==="denseViewportProjection"||kind==="getProperties")label="viewport_batch";
 else if(fn==="credentialGeometry")label="credential_geometry";
 else if(kind==="count"||/playwright_protected_view\.mjs/u.test(new Error().stack??""))label="credential_scan";
 else if(kind==="handleEvaluate"||/playwright_semantics\.mjs/u.test(new Error().stack??""))label="element_reads";
 else label="other";
 const key=label+" / "+fn;
 functionNames.set(key,(functionNames.get(key)??0)+1);
 return label;
}
function wrap(target,name,kind=name){
 const original=target[name];
 target[name]=function(...args){
  if(!recording)return original.apply(this,args);
  const started=performance.now();
  const label=classify(kind,args);
  const finish=()=>{const entry=stage(label);entry.calls++;entry.ms+=performance.now()-started;};
  let result;
  try{result=original.apply(this,args);}catch(error){finish();throw error;}
  return Promise.resolve(result).finally(finish);
 };
}

const browser=await chromium.launch({headless:true,chromiumSandbox:true});
try{
 const page=await browser.newPage({viewport:{width:1200,height:800}});
 await page.route(denseOrigin+"/**",route=>route.fulfill({contentType:"text/html",body:denseObservationHtml({filler:FILLER,below:BELOW})}));
 await page.goto(denseOrigin+"/dense");
 const locatorPrototype=Object.getPrototypeOf(page.locator("body"));
 const framePrototype=Object.getPrototypeOf(page.mainFrame());
 const pagePrototype=Object.getPrototypeOf(page);
 const handle=await page.evaluateHandle(()=>document.body);
 const handlePrototype=Object.getPrototypeOf(handle);
 const array=await page.evaluateHandle(()=>[]);
 const arrayPrototype=Object.getPrototypeOf(array);
 await array.dispose();
 wrap(arrayPrototype,"getProperties");
 wrap(pagePrototype,"evaluateHandle");
 for(const name of ["ariaSnapshotJSON","elementHandle","evaluateAll","evaluate","count"])if(typeof locatorPrototype[name]==="function")wrap(locatorPrototype,name);
 for(const name of ["evaluate","evaluateAll"])if(typeof framePrototype[name]==="function")wrap(framePrototype,name);
 if(typeof pagePrototype.ariaSnapshotJSON==="function")wrap(pagePrototype,"ariaSnapshotJSON");
 if(typeof pagePrototype.evaluate==="function")wrap(pagePrototype,"evaluate");
 if(typeof handlePrototype.evaluate==="function")wrap(handlePrototype,"evaluate","handleEvaluate");
 const ui=createBrowserNavigation(page,denseOrigin,async()=>({authenticated:true}),
   {effectGate:createEffectGate(),snapshotBudgetMs:30000,compactBudgetMs:30000,
    ...(DENSE_THRESHOLD===undefined?{}:{denseNodeThreshold:DENSE_THRESHOLD})});
 const report={n:N,filler:FILLER,below:BELOW,dense_threshold:DENSE_THRESHOLD??"default",fixture:{nodes:await page.evaluate(()=>document.getElementsByTagName("*").length)},views:{}};
 for(const view of ["overview","compact","interactive"]){
  await ui.observe({view});
  const wall=[],bytes=[];
  stages.clear();
  recording=true;
  for(let index=0;index<N;index++){
   const started=performance.now();
   const observed=await ui.observe({view});
   wall.push(performance.now()-started);
   if(observed.status!=="OK")throw Error(view+": "+JSON.stringify(observed).slice(0,200));
   const started2=performance.now();
   bytes.push(Buffer.byteLength(JSON.stringify(observed)));
   report.serialize_ms=(report.serialize_ms??[]);report.serialize_ms.push(performance.now()-started2);
  }
  recording=false;
  report.views[view]={wall_ms:latencyStats(wall),bytes:bytes[0],
   per_call_stage_ms:Object.fromEntries([...stages].map(([name,entry])=>[name,{calls_per_observe:+(entry.calls/N).toFixed(1),summed_ms_per_observe:+(entry.ms/N).toFixed(1)}]))};
 }
 report.serialize_ms=latencyStats(report.serialize_ms);
 report.evaluated_functions=Object.fromEntries(functionNames);
 console.log(JSON.stringify(report,null,1));
 if(OUT)await writeFile(OUT,JSON.stringify(report,null,1));
}finally{await browser.close();}
