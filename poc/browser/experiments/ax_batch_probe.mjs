// A2 design probe (no product code touched): what does one accessibility snapshot of the dense fixture cost, with and
// without boxes, and how fast is a single in-page read of every viewport control once the element handles come back
// as one array? The answer decides whether the per-control round trips of the dense observation can collapse.
//   node experiments/ax_batch_probe.mjs [N]
import {chromium} from "playwright";
import {denseOrigin,denseObservationHtml} from "../observe_fixture_page.mjs";

const N=Number(process.argv[2]??10);
const browser=await chromium.launch({headless:true,chromiumSandbox:true});
const stats=values=>{const s=[...values].sort((a,b)=>a-b);return {n:s.length,p50:+s[Math.floor(s.length/2)].toFixed(1),max:+s.at(-1).toFixed(1)};};
async function time(label,run){
  const samples=[];let last;
  for(let i=0;i<N;i++){const t=performance.now();last=await run();samples.push(performance.now()-t);}
  console.log(label.padEnd(44),JSON.stringify(stats(samples)),last===undefined?"":String(last).slice(0,80));
}
try{
  const page=await browser.newPage({viewport:{width:1200,height:800}});
  await page.route(denseOrigin+"/**",route=>route.fulfill({contentType:"text/html",body:denseObservationHtml({filler:6000,below:0})}));
  await page.goto(denseOrigin+"/dense");
  console.log("nodes",await page.evaluate(()=>document.getElementsByTagName("*").length));
  await time("page.ariaSnapshotJSON ai boxes",async()=>{const t=await page.ariaSnapshotJSON({mode:"ai",boxes:true,timeout:15000});return JSON.stringify(t).length+" bytes";});
  await time("page.ariaSnapshotJSON ai no boxes",async()=>{const t=await page.ariaSnapshotJSON({mode:"ai",timeout:15000});return JSON.stringify(t).length+" bytes";});
  await time("locator(main).ariaSnapshotJSON ai boxes",async()=>{const t=await page.locator("body").ariaSnapshotJSON({mode:"ai",boxes:true,depth:1,timeout:15000});return JSON.stringify(t).length+" bytes";});
  // One round trip for all candidate elements, one for reading them.
  const selector="a[href],button,input,select,textarea,[role=button],[role=link],[role=tab],[role=menuitem],[tabindex]";
  await time("evaluateHandle(array of viewport controls)",async()=>{
    const array=await page.evaluateHandle(sel=>[...document.querySelectorAll(sel)].filter(el=>{const r=el.getBoundingClientRect();return r.width>0&&r.height>0&&r.bottom>0&&r.top<innerHeight&&r.right>0&&r.left<innerWidth;}),selector);
    const count=await array.evaluate(list=>list.length);
    await array.dispose();return count+" controls";});
  await time("one evaluate: read all viewport controls",async()=>{
    const rows=await page.evaluate(sel=>[...document.querySelectorAll(sel)].filter(el=>{const r=el.getBoundingClientRect();return r.width>0&&r.height>0&&r.bottom>0&&r.top<innerHeight&&r.right>0&&r.left<innerWidth;}).map(el=>{const r=el.getBoundingClientRect();return {tag:el.tagName,type:el.getAttribute("type"),role:el.getAttribute("role"),label:el.getAttribute("aria-label"),text:(el.textContent||"").slice(0,80),x:r.x,y:r.y,w:r.width,h:r.height,disabled:el.disabled===true};}),selector);
    return rows.length+" rows";});
}finally{await browser.close();}
