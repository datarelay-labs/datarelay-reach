import assert from "node:assert/strict";
import {test} from "node:test";
import {assertEquivalent} from "./equivalence.mjs";
import {assembleRun,compareRuns,operations,parseOptions} from "./equivalent_report.mjs";
import {accountWindow} from "./equivalent_window.mjs";
import {processSample} from "./equivalent_proc.mjs";
import {createEquivalentRaw} from "./equivalent_raw.mjs";

test("C47 CLI defaults and explicit member counts",()=>{
  assert.deepEqual(parseOptions(["--out","out"]),{mode:"reach",members:10,rounds:5,think_ms:1500,out:"out",json:false});
  for(const members of [1,3,5,10,11])
    assert.equal(parseOptions(["--out","out","--members",String(members)]).members,members);
  assert.equal(parseOptions(["--out","out","--mode","raw-shared","--think-ms","0","--json"]).json,true);
});

test("C47 CLI rejects invalid modes, bounds and missing output directory",()=>{
  for(const args of [["--mode","other"],["--members","0"],["--members","9007199254740992"],["--members","2.5"],
    ["--rounds","0"],["--rounds","101"],["--rounds","2e1"],["--think-ms=-1"],["--think-ms","60001"],
    ["--random"],["5"]])assert.throws(()=>parseOptions(["--out","out",...args]));
  assert.throws(()=>parseOptions([]),/--out/u);
});

function sample(at,entries,values={}){
  const processes=new Map(entries.map(([id,start,ticks])=>[id+":"+start,{start,ticks}]));
  return {at,boot_ticks:100+at/10,processes,values:{
    tree_process_count:processes.size,tree_cpu_ticks:entries.reduce((sum,entry)=>sum+entry[2],0),tree_pss_bytes:100,tree_descendant_open_fds:10,node_open_fds:7,...values
  }};
}
test("C47 CPU window uses zero for new identities and retains last ticks of exited processes",()=>{
  const first=sample(0,[[1,0,10],[2,0,20]]);
  const middle=sample(250,[[1,0,17],[2,0,27],[3,110,4]],{tree_pss_bytes:200,node_open_fds:9});
  const last=sample(500,[[1,0,22],[2,140,9],[3,110,8]]);
  assert.deepEqual(accountWindow([first,middle,last],100),{
    wall_ms:500,cpu_ticks:36,cpu_seconds:0.36,ticks_per_second:100,start_cpu_ticks:30,end_cpu_ticks:39,average_cores:0.72,
    cpu_complete:false,processes_lost_from_tree:1,incomplete_samples:0,samples:3,
    peak_pss_bytes:200,peak_process_count:3,peak_descriptor_count:19
  });
});

test("C47 truncated endpoints invalidate CPU and truncated interior samples do not inflate peaks",()=>{
  const first=sample(0,[[1,0,10]]);
  const middle=sample(250,[[1,0,30]],{truncated:true,tree_pss_bytes:999});
  const last=sample(500,[[1,0,32]]);
  const interior=accountWindow([first,middle,last],100);
  assert.equal(interior.cpu_ticks,22);
  assert.equal(interior.cpu_complete,false);
  assert.equal(interior.peak_pss_bytes,100);
  assert.equal(interior.incomplete_samples,1);
  assert.equal(accountWindow([first,middle],100).cpu_seconds,null);
  assert.equal(accountWindow([{...first,values:{truncated:true}},last],100).average_cores,null);
});

test("C47 process sampler uses the harness PID and agrees with the sampler tick total",()=>{
  const sample=processSample(100);
  assert.ok([...sample.processes.keys()].some(key=>key.startsWith(process.pid+":")));
  assert.equal([...sample.processes.values()].reduce((sum,{ticks})=>sum+ticks,0),sample.values.tree_cpu_ticks);
});

const config={members:10,rounds:5,think_ms:1500};
const environment={commit_sha:"abc",source_sha256:"def",node:"v1",chromium:"v2",cpu_model:"cpu",logical_cores:8,hostname:"fixture"};
function run(mode,ms,cpu,complete=true){
  const samples=operations.flatMap(operation=>[1,2,ms].map(ms=>({operation,fixture:"dense",ms,error:null})));
  return assembleRun({...config,mode},environment,samples,{cpu_seconds:cpu,cpu_complete:complete},"PASS",mode==="reach"?12:null);
}
test("C47 report schema, nearest-rank statistics and error-class rates",()=>{
  const run=assembleRun(config,environment,[
    {operation:"act",fixture:"dense",ms:5,error:"OUTCOME_UNVERIFIED"},
    {operation:"act",fixture:"dense",ms:8,error:null}
  ],{wall_ms:100},"PASS",null);
  assert.deepEqual(Object.keys(run),["schema_version","config","environment","equivalence","window",
    "event_loop_delay_p99_ms","operations","fixtures","errors"]);
  assert.deepEqual(run.operations.act,{count:2,min:5,p50:5,p95:8,p99:8,max:8});
  assert.equal(run.operations.capture.p95,null);
  assert.equal(run.fixtures.dense.act.max,8);
  assert.deepEqual(run.errors,{attempts:2,count:1,rate:0.5,by_class:{OUTCOME_UNVERIFIED:{count:1,rate:0.5}}});
});

test("C47 report gives ratios and flags misses at ten members",()=>{
  const raw=run("raw",10,10);
  const reach=run("reach",31,95);
  const result=compareRuns(reach,raw);
  assert.equal(result.reach_over_raw_ms.observe_compact.p95,3.1);
  assert.equal(result.reach_over_raw_cpu_seconds,9.5);
  assert.equal(result.arch_02.status,"FAIL");
  assert.equal(result.arch_04.at_or_below_baseline,"FAIL");
  assert.equal(result.arch_04.status,"FAIL");
  const boundary=compareRuns(run("reach",30,46.21),raw);
  assert.equal(boundary.arch_02.status,"PASS");
  assert.equal(boundary.arch_04.status,"PASS");
});

test("C47 report withholds ratios on incompatible runs and handles partial CPU",()=>{
  const reach=run("reach",30,40,false),raw=run("raw",10,20);
  assert.equal(compareRuns(reach,raw).reach_over_raw_cpu_seconds,null);
  assert.equal(compareRuns(reach,raw).arch_04.status,"NOT_RUN");
  assert.equal(compareRuns(run("reach",30,60,false),raw).arch_04.status,"FAIL");
  for(const peer of [null,run("raw-shared",10,20),{...raw,environment:{...environment,source_sha256:"other"}},
    {...raw,equivalence:"FAIL"},{...raw,errors:{count:1}}]){
    assert.equal(compareRuns(reach,peer).reach_over_raw_ms,null);
    assert.equal(compareRuns(reach,peer).arch_02.status,"NOT_RUN");
  }
});

const observation=(...items)=>({status:"OK",data:{items}});
const control={role:"button",name:"Control",ref:"x"};
test("C47 comparator ignores reference identities, order and timings",()=>{
  const other={role:"generic",clickable:true,text:"Pointer",ref:"y"};
  assert.doesNotThrow(()=>assertEquivalent("observe_interactive",observation(control,other,control),
    {...observation({...other,ref:"z"},{...control,ref:"a",enabled:true},{...control,ref:"b"}),elapsed_ms:100}));
});
test("C47 comparator counts: the same control twice is not the same as once",()=>{
  assert.throws(()=>assertEquivalent("observe_interactive",observation(control,control),observation(control)),
    /"missing":\[[^\]]*\],?.*"extra":\[\]/u);
});
test("C47 comparator rejects missing controls, changed enabled state, scope and outcome decisions",()=>{
  for(const actual of [observation(),observation({...control,disabled:true}),
    {status:"OK",data:{items:[control],truncated:true,reason:"viewport_scope"}}])
    assert.throws(()=>assertEquivalent("observe_interactive",observation(control),actual),/Equivalence mismatch/u);
  assert.throws(()=>assertEquivalent("act",{status:"OK",data:{outcome_detail:"expected_result"}},
    {status:"OUTCOME_UNVERIFIED"}),/Equivalence mismatch/u);
  assert.throws(()=>assertEquivalent("ready",{status:"OK",data:{state:"READY"}},
    {status:"OK",data:{state:"PARTIAL"}}),/Equivalence mismatch/u);
});

test("C47 raw observation withholds results when a child frame is unreadable",async()=>{
  const top={locator:()=>({count:async()=>0}),childFrames:()=>[child]};
  const child={locator:()=>({count:async()=>{throw Error("unreadable");}}),childFrames:()=>[]};
  const page={on(){},url:()=>"https://fixture.invalid/",frames:()=>[top,child],mainFrame:()=>top};
  const raw=createEquivalentRaw(page,{origin:"https://fixture.invalid",limits:{timeout:100},
    denseNodeThreshold:6000,credentialSelector:'input[type="password"]'});
  assert.deepEqual(await raw.observe({view:"interactive"}),{status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});
});
