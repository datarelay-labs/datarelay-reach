// Accept journalctl -o cat or journalctl -o json, including mixed service events.
import {createReadStream} from "node:fs";
import {createInterface} from "node:readline";
import {callPhases} from "../call_timing.mjs";
import {latencyStats} from "../../browser/bench_stats.mjs";

if(process.argv.length!==3){
 console.error("Usage: node poc/mcp/tools/summarize-call-timing.mjs JOURNAL_FILE");
 process.exit(2);
}

const tools=new Map();
for await(const line of createInterface({input:createReadStream(process.argv[2]),crlfDelay:Infinity})){
 let record;
 try{
   record=JSON.parse(line);
   if(typeof record?.MESSAGE==="string")record=JSON.parse(record.MESSAGE);
 }catch{continue;}
 if(record?.event!=="mcp_call_timing"||typeof record.tool!=="string")continue;
 if(!tools.has(record.tool))tools.set(record.tool,new Map());
 const phases=tools.get(record.tool);
 for(const phase of ["total",...callPhases]){
   const ms=phase==="total"?record.ms:record.phase_ms?.[phase];
   if(!Number.isSafeInteger(ms)||ms<0)continue;
   if(!phases.has(phase))phases.set(phase,[]);
   phases.get(phase).push(ms);
 }
}
const summary=Object.create(null);
for(const [tool,phases] of tools){
 summary[tool]=Object.fromEntries([...phases].map(([phase,samples])=>{
   const {count,p50,p95}=latencyStats(samples);
   return [phase,{count,p50,p95}];
 }));
}
console.log(JSON.stringify(summary,null,2));
