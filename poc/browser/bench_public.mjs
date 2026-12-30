// Browser Harness Optimization (E2E follow-up): in-process MCP handler path (workspace + real Chromium binding +
// real public sites), without the HTTP gateway/OAuth. Reports wall time of each tool call and payload bytes.
// Run: node bench_public.mjs [N] [out.json] [site...]
import {writeFile} from "node:fs/promises";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {createBrowserWorkspace} from "../mcp/browser_workspace.mjs";
import {createBrowserMcpServer} from "../mcp/browser_mcp_server.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {finish,latencyStats,repetitions} from "./bench_stats.mjs";

const N=repetitions(process.argv[2]??5),OUT=process.argv[3],problems=[];
const sites=process.argv.slice(4).length?process.argv.slice(4):["https://example.com/","https://news.ycombinator.com/","https://developer.mozilla.org/en-US/","https://www.naver.com/"];
const policy=createDpTargetPolicy({});
const registry={list:()=>[],select:()=>({status:"SITE_UNAVAILABLE"}),changing:()=>false};
const bindings=new Set();
const preparePublic=async args=>{
  const binding=await openPlaywrightBinding({publicContext:true,generic:true,resolveDestination:policy.resolveDestination,loginTtlMs:30000,sessionTtlMs:null,idleTtlMs:600000,
    signal:args.signal,onClosed:args.onEnded,registeredOrigin:args.registeredOrigin});
  bindings.add(binding);return binding;
};
const workspace=createBrowserWorkspace({owner:"grant-bench",member:"bench",resource:"https://gateway.test/mcp",registry,preparePublic});
const server=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false});
const clock=()=>performance.now();
const timed=async(name,args)=>{
  const t=clock();
  const response=await server.handlers.callTool({params:{name,arguments:args}},{});
  const ms=clock()-t,text=response.content[0].text;
  let body;try{body=JSON.parse(text);}catch{body={status:"NOT_JSON"};}
  return {ms,bytes:Buffer.byteLength(text),body};
};
const out={n:N,sites:{}};
try{
  for(const url of sites){
    const rows={navigate:[],observe:[],observe_bytes:[],target:[],target_bytes:[],target_statuses:{},truncated:0,statuses:{}};
    let chosen=null;
    for(let i=0;i<N;i++){
      const nav=await timed("browser_navigate",{url});
      rows.navigate.push(nav.ms);
      if(nav.body.status!=="OK")problems.push(`${url} navigate ${i+1}: ${nav.body.status}`);
      const page_id=nav.body.data?.page_id??nav.body.page_id;
      const obs=await timed("browser_observe",{view:"interactive",...(page_id?{page_id}:{})});
      rows.observe.push(obs.ms);rows.observe_bytes.push(obs.bytes);
      rows.statuses[obs.body.status]=(rows.statuses[obs.body.status]??0)+1;
      if(obs.body.status!=="OK")problems.push(`${url} observe ${i+1}: ${obs.body.status}`);
      if(obs.body.data?.truncated||obs.body.data?.omitted)rows.truncated++;
      if(i===0)rows.sample_keys=Object.keys(obs.body.data??{});
      // Same page, same control: how long does naming the control take compared with observing the whole page?
      if(!chosen){
        const items=obs.body.data?.items??[];
        const seen=new Map();for(const item of items)if(item.name)seen.set(item.role+"\u0000"+item.name,(seen.get(item.role+"\u0000"+item.name)??0)+1);
        chosen=items.find(item=>item.ref&&item.name&&item.name.length>=2&&item.name.length<=60&&!item.frame&&!item.credential&&
          ["button","link","textbox","searchbox","combobox","menuitem","tab"].includes(item.role)&&seen.get(item.role+"\u0000"+item.name)===1)??null;
        if(chosen)rows.chosen={role:chosen.role,name:chosen.name};
      }
      if(chosen){
        const found=await timed("browser_observe",{view:"target",target:{role:chosen.role,name:chosen.name},...(page_id?{page_id}:{})});
        rows.target.push(found.ms);rows.target_bytes.push(found.bytes);
        if(found.body.status!=="OK")problems.push(`${url} target ${i+1}: ${found.body.status}`);
        rows.target_statuses[found.body.status]=(rows.target_statuses[found.body.status]??0)+1;
      }
    }
    out.sites[url]={navigate_ms:latencyStats(rows.navigate),observe_ms:latencyStats(rows.observe),observe_bytes:latencyStats(rows.observe_bytes),
      truncated_runs:rows.truncated,statuses:rows.statuses,data_keys:rows.sample_keys,chosen:rows.chosen,
      target_ms:rows.target.length?latencyStats(rows.target):null,target_bytes:rows.target.length?latencyStats(rows.target_bytes):null,target_statuses:rows.target_statuses};
    if(!chosen)problems.push(`${url}: no control to ask for by name`);
    console.log(url,JSON.stringify(out.sites[url]));
  }
}finally{
  for(const b of bindings)await b.close?.().catch(()=>{});
}
if(OUT)await writeFile(OUT,JSON.stringify({...out,problems},null,1));
process.exit(finish(problems));
