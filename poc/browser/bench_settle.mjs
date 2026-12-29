// Browser Harness Optimization H01: action latency baseline on fixed fixtures. Measures what the product already
// reports (outcome_facts.waited_ms) against the wall time of each act, so the time spent outside the outcome
// tracker is visible. No instrumentation is added to the product. Run: node bench_settle.mjs [N] [out.json]
import {createServer} from "node:http";
import {writeFile} from "node:fs/promises";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {finish,latencyStats,repetitions} from "./bench_stats.mjs";

const N=repetitions(process.argv[2]??20),OUT=process.argv[3];
const shell=(body,script="")=>"<!doctype html><meta charset=utf-8><title>bench</title><body>"+body+"<script>"+script+"</script>";
const pages={
 // DOM replacement fixture: every rerender replaces all nodes (new ids and classes, order flips).
 "/replace":shell('<h1>Account Settings</h1><div id="app"></div><p id="log">clicks: 0</p>',
  `let clicks=0,gen=0;const rid=()=>Math.random().toString(36).slice(2,8);
function render(){gen++;const app=document.getElementById("app");app.innerHTML="";const form=document.createElement("form");form.onsubmit=e=>e.preventDefault();
const w=[\`<div><label for="em-\${gen}">Email address</label><input id="em-\${gen}" class="i-\${rid()}" type="email"></div>\`,
\`<div><span><button type="button" class="b-\${rid()}" data-gen="\${gen}">Save changes</button></span></div>\`,
\`<div><button type="button" class="b-\${rid()}">Cancel</button></div>\`];if(gen%2)w.reverse();form.innerHTML=w.join("");app.appendChild(form);
form.querySelectorAll("button").forEach(b=>{if(b.textContent==="Save changes")b.onclick=()=>{clicks++;document.getElementById("log").textContent="clicks: "+clicks+" gen: "+b.dataset.gen+" email: "+form.querySelector("input").value;};});}
window.rerender=render;render();`),
 // Quiet page with one control per outcome kind.
 "/static":shell('<h1>Static</h1><label>Name <input id="name"></label><button id="noop">Noop</button><button id="mutate">Mutate</button>'+
  '<button id="slow">Slow request</button><label>Search <input id="search"></label><ul id="out"></ul>',
  `const out=document.getElementById("out");const add=t=>{const li=document.createElement("li");li.textContent=t;out.append(li);};
document.getElementById("mutate").onclick=()=>add("mutated");
document.getElementById("slow").onclick=()=>fetch("/slow").then(r=>r.text()).then(add);
let timer;document.getElementById("search").addEventListener("input",()=>{clearTimeout(timer);timer=setTimeout(()=>fetch("/quick").then(r=>r.text()).then(add),300);});`),
 // A request that never completes, as a long poll does.
 "/longpoll":shell('<h1>Long poll</h1><button id="noop">Noop</button>','fetch("/hang").catch(()=>{});'),
 // A page that keeps changing, as a live dashboard does.
 "/live":shell('<h1>Live</h1><button id="noop">Noop</button><p id="tick">0</p>','let n=0;setInterval(()=>{document.getElementById("tick").textContent=String(++n);},100);')
};
const server=createServer((request,response)=>{
 const path=request.url.split("?")[0];
 if(path==="/slow"){setTimeout(()=>{response.writeHead(200,{"content-type":"text/plain"});response.end("slow done");},700);return;}
 if(path==="/quick"){setTimeout(()=>{response.writeHead(200,{"content-type":"text/plain"});response.end("quick done");},100);return;}
 if(path==="/hang"){response.writeHead(200,{"content-type":"text/plain"});response.write("x");return;}
 if(pages[path]){response.writeHead(200,{"content-type":"text/html"});response.end(pages[path]);return;}
 response.writeHead(404).end();
});
await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
const origin="http://127.0.0.1:"+server.address().port;
const browser=await chromium.launch({headless:true,chromiumSandbox:true});
const round=value=>Math.round(value*10)/10;
const clock=()=>performance.now();
const result={head:process.env.BENCH_HEAD??null,chromium:browser.version(),n:N,cases:{}};
async function open(path){
 const context=await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block"});
 const page=await context.newPage();
 const ui=createBrowserNavigation(page,origin,async()=>({authenticated:true}),{effectGate:createEffectGate()});
 await page.goto(origin+path);
 return {context,page,ui};
}
const item=(o,name)=>o.data?.items?.find(entry=>entry.name===name&&entry.ref);
const act=(o,target,kind,extra={})=>({revision:o.data.revision,ref:target.ref,kind,...extra});
const summarize=rows=>{
 const column=key=>rows.map(row=>row[key]).filter(value=>typeof value==="number");
 return {n:rows.length,ok:rows.filter(row=>row.ok).length,total_ms:latencyStats(column("total_ms")),waited_ms:latencyStats(column("waited_ms")),
   outside_settle_ms:latencyStats(column("outside_ms")),loading_true:rows.filter(row=>row.loading===true).length};
};
async function timed(ui,request){
 const started=clock();
 const response=await ui.act_ref(request);
 const total=clock()-started,facts=response.data?.outcome_facts??{};
 return {status:response.status,total_ms:round(total),waited_ms:facts.waited_ms,outside_ms:round(total-(facts.waited_ms??0)),loading:facts.loading,dom_changed:facts.dom_changed};
}
// `before` is read ahead of every single action: an effect an earlier one left on the page proves nothing about this one.
async function single(name,path,controls){
 const {context,page,ui}=await open(path);
 try{
  const rows={};
  for(let i=0;i<N;i++){
   const o=await ui.observe({view:"interactive"});
   for(const [label,control,kind,extra,expect,read] of controls){
    const target=item(o,control),before=await read?.(page);
    const row=target?await timed(ui,act(o,target,kind,typeof extra==="function"?extra(i):extra)):{status:"MISSING"};
    row.ok=row.status==="OK"&&(expect?await expect(page,i,before):true);
    (rows[label]??=[]).push(row);
   }
  }
  result.cases[name]=Object.fromEntries(Object.entries(rows).map(([label,list])=>[label,summarize(list)]));
 }finally{await context.close();}
}
// Case 1: DOM replacement, then fill and click on a fresh observation. The report-defined 20/20 scenario.
{
 const {context,page,ui}=await open("/replace");
 try{
  const rows=[];
  const stale=await (async()=>{const o=await ui.observe({view:"interactive"});const save=item(o,"Save changes");await page.evaluate(()=>window.rerender());return (await ui.act_ref(act(o,save,"click"))).status;})();
  for(let i=1;i<=N;i++){
   await page.evaluate(()=>window.rerender());
   const gen=await page.locator("button[data-gen]").getAttribute("data-gen");
   const started=clock();
   const o=await ui.observe({view:"interactive"});
   const observe=clock()-started;
   const input=item(o,"Email address"),save=item(o,"Save changes");
   const fill=await timed(ui,act(o,input,"fill",{text:"u"+i+"@ex.com"}));
   const click=await timed(ui,act(o,save,"click"));
   const log=await page.locator("#log").innerText();
   rows.push({observe_ms:round(observe),fill,click,iteration_ms:round(clock()-started),ok:fill.status==="OK"&&click.status==="OK"&&log==="clicks: "+i+" gen: "+gen+" email: u"+i+"@ex.com"});
  }
  const pick=select=>rows.map(select);
  result.cases.replace_fill_click={stale_status:stale,n:rows.length,pass:rows.filter(row=>row.ok).length,
   observe_ms:latencyStats(pick(row=>row.observe_ms)),fill_total_ms:latencyStats(pick(row=>row.fill.total_ms)),fill_waited_ms:latencyStats(pick(row=>row.fill.waited_ms)),
   click_total_ms:latencyStats(pick(row=>row.click.total_ms)),click_waited_ms:latencyStats(pick(row=>row.click.waited_ms)),iteration_ms:latencyStats(pick(row=>row.iteration_ms))};
 }finally{await context.close();}
}
const added=page=>page.locator("#out li").count();
// Case 2: quiet page. fill without DOM change, a click with no effect, a click that changes the DOM.
await single("static","/static",[
 ["fill_no_dom_change","Name","fill",index=>({text:"n"+index}),async(page,index)=>await page.locator("#name").inputValue()==="n"+index],
 ["click_no_effect","Noop","click",{},async(page,_index,before)=>await added(page)===before,added],
 ["click_dom_change","Mutate","click",{},async(page,_index,before)=>await added(page)===before+1,added]
]);
// Case 3: effects that start after the dispatch. The action result must not hide them (see delayed_effect_ok).
{
 const {context,page,ui}=await open("/static");
 try{
  const rows=[];
  for(let i=0;i<Math.min(N,5);i++){
   const o=await ui.observe({view:"interactive"});
   const before=await page.locator("#out li").count();
   const row=await timed(ui,act(o,item(o,"Slow request"),"click"));
   // The page request takes 700 ms; the result is read after it finished.
   await page.waitForFunction(count=>document.querySelectorAll("#out li").length>count,before,{timeout:3000});
   rows.push({...row,ok:row.status==="OK"});
  }
  result.cases.delayed_request_click=summarize(rows);
  const debounce=[];
  for(let i=0;i<Math.min(N,5);i++){
   const o=await ui.observe({view:"interactive"});
   const before=await page.locator("#out li").count();
   const row=await timed(ui,act(o,item(o,"Search"),"fill",{text:"q"+i}));
   await page.waitForFunction(count=>document.querySelectorAll("#out li").length>count,before,{timeout:3000});
   debounce.push({...row,ok:row.status==="OK"});
  }
  result.cases.debounced_fill=summarize(debounce);
 }finally{await context.close();}
}
// Case 4: pages whose state never goes quiet. These bound the cost of one action to the settle budget.
await single("longpoll_page","/longpoll",[["click_no_effect","Noop","click",{}]]);
await single("live_page","/live",[["click_no_effect","Noop","click",{}]]);
await browser.close();server.close();
const problems=[];
for(const [name,value] of Object.entries(result.cases))for(const [label,row] of value.n===undefined?Object.entries(value):[["",value]]){
 const good=row.ok??row.pass;
 if(!row.n||good!==row.n)problems.push(`${name} ${label}: ${good} of ${row.n} did what they were for`);
}
if(result.cases.replace_fill_click.stale_status==="OK")problems.push("a reference from before the page was replaced was still taken");
const text=JSON.stringify({...result,problems},null,1);
if(OUT)await writeFile(OUT,text);
console.log(text);
process.exitCode=finish(problems);
