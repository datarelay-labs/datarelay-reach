// What open sessions cost while nobody uses them, and what the first call after a rest costs, for 1, 5 and 10 members.
// Synthetic pages, real Chromium, the session binding of the product. Every member has a browser of their own.
// `--calls together` lets every member call in the same moment (the worst case); `apart` spreads the calls of a round over
// `--every` seconds, as members who read and think between their calls do.
//   node bench_idle_sessions.mjs [--members 1,5,10] [--seconds 15] [--rounds 5] [--rest off,on] [--page dashboard] [--calls apart] [--every 20]
import {parseArgs} from "node:util";
import {createServer} from "node:http";
import {readFileSync,readdirSync,writeFileSync} from "node:fs";
import {chromium} from "playwright";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {finish,repetitions} from "./bench_stats.mjs";

const {values}=parseArgs({options:{members:{type:"string",default:"1,5,10"},seconds:{type:"string",default:"15"},
 rounds:{type:"string",default:"5"},calls:{type:"string",default:"apart"},every:{type:"string",default:"20"},rest:{type:"string",default:"off,on"},page:{type:"string",default:"dashboard"},out:{type:"string"}}});
const TICK=100,rounds=repetitions(values.rounds),problems=[];
// A dashboard as security products draw them: a map with moving arcs (SVG), a canvas chart in an animation frame loop, a spinner
// (CSS), counters that change on a timer and a request every two seconds.
const pages={
 dashboard:`<!doctype html><title>Dashboard</title><style>@keyframes s{to{transform:rotate(360deg)}}.s{width:40px;height:40px;border:4px solid #08c;border-top-color:transparent;border-radius:50%;animation:s 1s linear infinite}</style>
  <h1>Overview</h1><nav>${Array.from({length:30},(_,i)=>`<a href="#${i}">Section ${i}</a> `).join("")}</nav><div class="s"></div>
  <svg width="1100" height="300">${Array.from({length:60},(_,i)=>`<path d="M${i*18} 10 Q 550 290 ${1090-i*18} 20" stroke="#c33" fill="none" stroke-dasharray="8 8"><animate attributeName="stroke-dashoffset" from="0" to="64" dur="1.2s" repeatCount="indefinite"/></path>`).join("")}</svg>
  <canvas width="1100" height="260"></canvas><table>${Array.from({length:40},(_,i)=>`<tr><td>Case ${i}</td><td class="n">0</td><td><button>Open ${i}</button></td></tr>`).join("")}</table>
  <script>const c=document.querySelector("canvas").getContext("2d");let n=0;(function f(){n++;c.clearRect(0,0,1100,260);for(let i=0;i<200;i++){c.fillStyle="hsl("+(i+n)%360+",70%,50%)";c.fillRect(i*5.5,260-(Math.sin((i+n)/15)+1)*120,4,(Math.sin((i+n)/15)+1)*120);}requestAnimationFrame(f);})();
  setInterval(()=>{for(const e of document.querySelectorAll(".n"))e.textContent=String(+e.textContent+1);},1000);setInterval(()=>fetch("/poll"),2000);</script>`,
 // Lighter, about what an open case list with one moving map costs.
 map:`<!doctype html><title>Map</title><h1>Overview</h1><svg width="1000" height="300">${Array.from({length:14},(_,i)=>`<path d="M${i*70} 10 Q 500 290 ${990-i*70} 20" stroke="#c33" fill="none" stroke-dasharray="8 8"><animate attributeName="stroke-dashoffset" from="0" to="64" dur="1.2s" repeatCount="indefinite"/></path>`).join("")}</svg>
  <table>${Array.from({length:40},(_,i)=>`<tr><td>Case ${i}</td><td><button>Open ${i}</button></td></tr>`).join("")}</table><script>setInterval(()=>fetch("/poll"),2000);</script>`,
 still:`<!doctype html><title>Still</title><h1>Still</h1>${Array.from({length:40},(_,i)=>`<button>Open ${i}</button>`).join("")}`
};
function descendants(root){
 const kids=new Map();
 for(const name of readdirSync("/proc"))if(/^\d+$/u.test(name))try{
  const text=readFileSync(`/proc/${name}/stat`,"utf8"),f=text.slice(text.lastIndexOf(")")+2).split(" ");
  const parent=+f[1];if(!kids.has(parent))kids.set(parent,[]);
  kids.get(parent).push({pid:+name,cpu:+f[11]+ +f[12]});
 }catch{}
 const all=[],go=pid=>{for(const kid of kids.get(pid)??[]){all.push(kid);go(kid.pid);}};
 go(root);
 return all;
}
const pss=()=>descendants(process.pid).reduce((sum,{pid})=>{try{return sum+ +/^Pss:\s+(\d+)/mu.exec(readFileSync(`/proc/${pid}/smaps_rollup`,"utf8"))[1];}catch{return sum;}},0)/1024;
function meter(){
 const before=new Map(descendants(process.pid).map(({pid,cpu})=>[pid,cpu])),own=process.cpuUsage(),at=performance.now();
 return {stop(){
  const seconds=(performance.now()-at)/1000,mine=process.cpuUsage(own);
  const browsers=descendants(process.pid).reduce((sum,{pid,cpu})=>sum+cpu-(before.get(pid)??cpu),0)/TICK/seconds*100;
  return {browsers:Math.round(browsers),service:Math.round((mine.user+mine.system)/1e4/seconds)};
 }};
}
async function cpu(ms){
 const running=meter();
 await new Promise(resolve=>setTimeout(resolve,ms));
 return running.stop();
}
const rank=(list,q)=>{const sorted=[...list].sort((a,b)=>a-b);return Math.round(sorted[Math.min(sorted.length-1,Math.ceil(q*sorted.length)-1)]);};
const rows=[];
for(const rest of values.rest.split(","))for(const members of values.members.split(",").map(repetitions)){
 const server=createServer((request,response)=>{response.writeHead(200,{"content-type":"text/html"});response.end(request.url==="/poll"?"ok":pages[values.page]);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port,open=[];
 try{
  for(let member=0;member<members;member++){
   const context=await chromium.launchPersistentContext("",{headless:true,chromiumSandbox:true,viewport:{width:1280,height:720}});
   const page=context.pages()[0];
   await page.goto(origin+"/");
   const binding=bindPlaywrightSession({page,origin,context,tabs:createNativePageRegistry(context,origin),generic:true,publicContext:true,
    effectGate:createEffectGate(),revokeHuman:async()=>true,closeBrowser:()=>context.close(),loginTtlMs:3600000,sessionTtlMs:3600000,
    ...(rest==="on"?{frameRest:{}}:{})});
   open.push({binding,ui:binding.listPages()[0].ui});
  }
  await new Promise(resolve=>setTimeout(resolve,20000));
  const idle=await cpu(values.seconds*1000),memory=Math.round(pss());
  const observe=[],click=[];
  let failed=0;
  const busy=meter();
  for(let round=0;round<rounds;round++){
   const next=performance.now()+values.every*1000;
   await Promise.all(open.map(async({ui},member)=>{
    if(values.calls==="apart")await new Promise(resolve=>setTimeout(resolve,member*values.every*1000/members));
    let at=performance.now();
    const seen=await ui.observe({view:"interactive"});
    observe.push(performance.now()-at);
    const item=seen.data?.items?.find(entry=>entry.name==="Open 3");
    at=performance.now();
    const pressed=item?await ui.act_ref({revision:seen.data.revision,ref:item.ref,kind:"click"}):null;
    click.push(performance.now()-at);
    if(pressed?.status!=="OK")failed++;
   }));
   await new Promise(resolve=>setTimeout(resolve,Math.max(0,next-performance.now())));
  }
  const used=busy.stop();
  const row={rest,members,calls_made:values.calls,idle_cpu_percent:idle.browsers,service_cpu_percent:idle.service,working_cpu_percent:used.browsers,pss_mib:memory,calls:observe.length*2,failed,
   observe_ms:{p50:rank(observe,.5),p95:rank(observe,.95)},click_ms:{p50:rank(click,.5),p95:rank(click,.95)}};
  rows.push(row);
  if(failed||observe.length!==rounds*members)problems.push(`${members} member(s), rest ${rest}: ${failed} of ${rounds*members} clicks failed`);
  console.log(JSON.stringify(row));
 }finally{await Promise.allSettled(open.map(({binding})=>binding.dispose()));server.close();}
}
if(values.out)writeFileSync(values.out,JSON.stringify({page:values.page,rows},null,1));
process.exit(finish(problems));
