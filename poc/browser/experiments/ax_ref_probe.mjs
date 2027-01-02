// A2 design probe: one page snapshot, then concurrent ref resolution (refs of the LAST snapshot stay valid).
import {chromium} from "playwright";
import {denseOrigin,denseObservationHtml} from "../observe_fixture_page.mjs";
const browser=await chromium.launch({headless:true,chromiumSandbox:true});
function flatten(nodes,out=[]){for(const n of nodes??[]){if(n&&typeof n==="object"){out.push(n);flatten(n.children,out);}}return out;}
try{
 for(const below of [0,300]){
  const page=await browser.newPage({viewport:{width:1200,height:800}});
  await page.route(denseOrigin+"/**",route=>route.fulfill({contentType:"text/html",body:denseObservationHtml({filler:6000,below})}));
  await page.goto(denseOrigin+"/dense");
  for(let round=0;round<3;round++){
   const t0=performance.now();
   const tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,timeout:20000});
   const t1=performance.now();
   const nodes=flatten(tree).filter(n=>typeof n.ref==="string"&&["button","link","textbox","combobox","checkbox"].includes(n.role));
   let live=0,max=0,found=0;
   const queue=[...nodes];
   async function worker(){for(let n;(n=queue.shift());){live++;max=Math.max(max,live);const h=await page.locator("aria-ref="+n.ref).elementHandle({timeout:5000}).catch(()=>null);if(h){found++;await h.dispose();}live--;}}
   await Promise.all(Array.from({length:12},worker));
   const t2=performance.now();
   console.log(JSON.stringify({below,round,snapshot_ms:Math.round(t1-t0),nodes:nodes.length,resolve_ms:Math.round(t2-t1),found,peak:max,withBox:nodes.filter(n=>n.box).length}));
  }
  await page.close();
 }
}finally{await browser.close();}
