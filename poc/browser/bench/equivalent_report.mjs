import {parseArgs} from "node:util";
import {latencyStats} from "../bench_stats.mjs";

export const operations=["navigate","observe_interactive","act","ready","observe_compact","capture"];
export const modes=["reach","raw","raw-shared"];

export function parseOptions(args){
  const {values}=parseArgs({args,options:{
    mode:{type:"string",default:"reach"},members:{type:"string",default:"10"},
    rounds:{type:"string",default:"5"},"think-ms":{type:"string",default:"1500"},
    out:{type:"string"},json:{type:"boolean"},help:{type:"boolean"}
  }});
  if(values.help)return values;
  function integer(key,min,max){
    const value=Number(values[key]);
    if(!/^\d+$/u.test(values[key])||!Number.isSafeInteger(value)||value<min||value>max)
      throw Error("--"+key+" must be an integer from "+min+" to "+max);
    return value;
  }
  if(!modes.includes(values.mode))throw Error("--mode must be reach, raw or raw-shared");
  if(!values.out?.trim())throw Error("--out is required");
  return {mode:values.mode,members:integer("members",1,Number.MAX_SAFE_INTEGER),rounds:integer("rounds",1,100),
    think_ms:integer("think-ms",0,60000),out:values.out,json:values.json??false};
}

export function assembleRun(config,environment,samples,window,equivalence,eventLoopP99){
  const errors={};
  for(const {error} of samples)if(error)errors[error]=(errors[error]??0)+1;
  const operationStats=entries=>Object.fromEntries(operations.map(operation=>[operation,
    latencyStats(entries.filter(sample=>sample.operation===operation).map(sample=>sample.ms))]));
  return {
    schema_version:1,config,environment,equivalence,window,event_loop_delay_p99_ms:eventLoopP99,
    operations:operationStats(samples),
    fixtures:Object.fromEntries([...new Set(samples.map(sample=>sample.fixture))].map(fixture=>[fixture,
      operationStats(samples.filter(sample=>sample.fixture===fixture))])),
    errors:{attempts:samples.length,count:Object.values(errors).reduce((a,b)=>a+b,0),
      rate:samples.length?samples.filter(sample=>sample.error).length/samples.length:0,
      by_class:Object.fromEntries(Object.entries(errors).map(([key,count])=>[key,{count,rate:count/samples.length}]))}
  };
}

const ratio=(reach,raw)=>Number.isFinite(reach)&&Number.isFinite(raw)&&raw>0?reach/raw:null;
const ruling=(value,limit)=>value==null?"NOT_RUN":value<=limit?"PASS":"FAIL";
export function compareRuns(reach,raw){
  const comparable=reach?.config.mode==="reach"&&raw?.config.mode==="raw"&&
    reach.schema_version===1&&raw.schema_version===1&&
    ["members","rounds","think_ms"].every(key=>reach.config[key]===raw.config[key])&&
    ["commit_sha","source_sha256","node","chromium","cpu_model","logical_cores","hostname"].every(
      key=>reach.environment[key]===raw.environment[key])&&
    reach.equivalence==="PASS"&&raw.equivalence==="PASS"&&
    reach.errors.count===0&&raw.errors.count===0;
  const latency=comparable?Object.fromEntries(operations.map(op=>[op,Object.fromEntries(
    ["p50","p95","p99","max"].map(stat=>[stat,ratio(reach.operations[op][stat],raw.operations[op][stat])]))])):null;
  const cpuComparable=comparable&&reach.window.cpu_complete&&raw.window.cpu_complete;
  const compact=reach?.config.members===10?latency?.observe_compact.p95??null:null;
  const auditCpu=92.42;
  const measuredCpu=reach?.config.members===10&&reach.equivalence==="PASS"&&reach.errors.count===0?
    reach.window.cpu_seconds:null;
  const cpuRuling=limit=>measuredCpu>limit?"FAIL":
    reach?.window.cpu_complete?ruling(measuredCpu,limit):"NOT_RUN";
  return {comparable,reach_over_raw_ms:latency,
    reach_over_raw_cpu_seconds:cpuComparable?ratio(reach.window.cpu_seconds,raw.window.cpu_seconds):null,
    arch_02:{ratio:compact,limit:3,status:ruling(compact,3)},
    arch_04:{audit_cpu_seconds:auditCpu,target_cpu_seconds:auditCpu/2,observed_cpu_seconds:measuredCpu,
      at_or_below_baseline:cpuRuling(auditCpu),status:cpuRuling(auditCpu/2)}};
}
