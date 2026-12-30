import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {mkdir,mkdtemp,readFile,rm,writeFile} from "node:fs/promises";
import {cpus,hostname} from "node:os";
import {join,resolve} from "node:path";
import {setTimeout as delay} from "node:timers/promises";
import {monitorEventLoopDelay} from "node:perf_hooks";
import {fileURLToPath} from "node:url";
import {parseOptions,assembleRun,compareRuns,operations} from "./equivalent_report.mjs";
import {accountWindow} from "./equivalent_window.mjs";
import {processSample} from "./equivalent_proc.mjs";
import {assertEquivalent} from "./equivalence.mjs";
import {createEquivalentRaw} from "./equivalent_raw.mjs";
import {cases,action,initial,witness,startFixtures} from "./equivalent_fixtures.mjs";

const hash=value=>createHash("sha256").update(value).digest("hex");
const root=fileURLToPath(new URL("../../../",import.meta.url));
const git=(...args)=>execFileSync("git",args,{cwd:root});
const browserSettings={viewport:{width:1200,height:800},serviceWorkers:"block",acceptDownloads:false};

async function sourceDigest(){
  const digest=createHash("sha256").update(git("diff","--binary","HEAD","--","poc/browser","poc/mcp"));
  const files=git("ls-files","--others","--exclude-standard","-z","--","poc/browser/bench","poc/browser/grid_fixture_page.mjs")
    .toString().split("\0").filter(Boolean).sort();
  for(const file of files)digest.update(file+"\0"+hash(await readFile(join(root,file)))+"\0");
  return digest.digest("hex");
}

async function allFinished(promises){
  const results=await Promise.allSettled(promises);
  const failure=results.find(result=>result.status==="rejected");
  if(failure)throw failure.reason;
  return results.map(result=>result.value);
}

async function run(config,out){
  // Playwright and Chromium create temporary profiles and runtime artifacts.
  // Set their temp root before loading Playwright or launching a browser.
  const scratch=await mkdtemp(join(out,".equivalent-"));
  const previousTmp=process.env.TMPDIR;
  process.env.TMPDIR=scratch;
  const resources=new Set(),sessions=new Set();
  // Closing is declared outside the try block: the cleanup in `finally` and the equivalence preflight both use it.
  const closeSession=async item=>{
    await item.context.close();
    await item.artifacts?.close();
    sessions.delete(item);
  };
  const closeBrowser=async browser=>{
    await browser.close();
    resources.delete(browser);
  };
  let fixture,primary;
  try{
    const [{chromium},{createBrowserNavigation},{createEffectGate},{createSessionArtifacts},
      {observationLimits,defaultDenseNodeThreshold},{credentialSelector}]=await Promise.all([
      import("playwright"),import("../playwright_navigation.mjs"),import("../effect_gate.mjs"),
      import("../session_artifacts.mjs"),import("../playwright_semantics.mjs"),import("../page_extract.mjs")
    ]);
    fixture=await startFixtures();
    const {origin}=fixture;
    const launch=async()=>{
      const browser=await chromium.launch({headless:true,chromiumSandbox:true,
        env:{...process.env,XDG_CONFIG_HOME:scratch,XDG_CACHE_HOME:scratch,XDG_RUNTIME_DIR:scratch}});
      resources.add(browser);
      return browser;
    };
    const session=async(browser,mode)=>{
      const context=await browser.newContext(browserSettings);
      const next={context};
      sessions.add(next);
      const page=await context.newPage();
      page.setDefaultTimeout(8000);
      await context.route("**/*",route=>new URL(route.request().url()).origin===origin?route.continue():route.abort());
      if(mode==="reach"){
        const verify=async()=>({authenticated:true});
        next.artifacts=createSessionArtifacts({origin,verify,evictDelivered:true});
        next.ui=createBrowserNavigation(page,origin,verify,{artifacts:next.artifacts,
          effectGate:createEffectGate(),captureAllowed:()=>true});
      }else{
        next.ui=createEquivalentRaw(page,{origin,limits:observationLimits,
          denseNodeThreshold:defaultDenseNodeThreshold,credentialSelector});
      }
      return next;
    };

    async function segment(member,name,call){
      const {ui,artifacts}=member;
      const target={surface:"page",path:"/"+name};
      const opened=await call("navigate",()=>ui.navigate({...target,expect:{witnesses:[initial]}}));
      const interactive=await call("observe_interactive",()=>ui.observe({view:"interactive"}));
      const control=interactive?.data?.items?.find(item=>item.role===action.role&&item.name===action.name);
      const acted=await call("act",()=>control?ui.act_ref({kind:"click",revision:interactive.data.revision,ref:control.ref,
        expect:{witnesses:[witness]}}):{status:"TARGET_NOT_FOUND"});
      const ready=await call("ready",()=>ui.ready({target,witnesses:[witness],wait_ms:5000}));
      const compact=await call("observe_compact",()=>ui.observe({view:"compact"}));
      await call("capture",async()=>{
        const result=await ui.capture({kind:"viewport"});
        if(result.status!=="OK")return result;
        const delivered=artifacts?await artifacts.read(result.data.id):null;
        if(delivered&&delivered.status!=="OK")return delivered;
        const bytes=delivered?.data.bytes??result.original;
        if(!Buffer.isBuffer(bytes)||bytes.length!==result.data.bytes||hash(bytes)!==result.data.sha256||
           bytes.subarray(0,8).toString("hex")!=="89504e470d0a1a0a")return {status:"ARTIFACT_MISMATCH"};
        return {status:"OK"};
      });
      return {navigate:opened,observe_interactive:interactive,act:acted,ready,observe_compact:compact};
    }
    function resultError(operation,result){
      if(result?.status!=="OK")return result?.status??"HARNESS_ERROR";
      if((operation==="act"||operation==="navigate")&&result.data?.outcome_detail!=="expected_result")
        return "WITNESS_UNVERIFIED";
      if(operation==="ready"&&result.data?.state!=="READY")return result.data?.state??"NOT_READY";
      return null;
    }
    async function verifyFixture(member,name){
      return segment(member,name,async(operation,perform)=>{
        const result=await perform();
        assert.equal(resultError(operation,result),null,name+" "+operation);
        return result;
      });
    }
    const preflight=await launch();
    const reachCheck=await session(preflight,"reach"),rawCheck=await session(preflight,"raw");
    const reference=new Map();
    for(const name of cases){
      const reach=await verifyFixture(reachCheck,name);
      const raw=await verifyFixture(rawCheck,name);
      for(const operation of Object.keys(reach))assertEquivalent(operation,reach[operation],raw[operation]);
      const refInput=projection=>({kind:"click",revision:projection.data.revision,
        ref:projection.data.items.find(item=>item.role===action.role&&item.name===action.name).ref});
      const reachStale=await reachCheck.ui.act_ref(refInput(reach.observe_interactive));
      const rawStale=await rawCheck.ui.act_ref(refInput(raw.observe_interactive));
      assert.equal(reachStale.status,"STALE_REFERENCE");
      assertEquivalent("act",reachStale,rawStale);
      const missing={target:{surface:"page",path:"/"+name},witnesses:[initial],wait_ms:250};
      const reachPartial=await reachCheck.ui.ready(missing),rawPartial=await rawCheck.ui.ready(missing);
      assert.equal(reachPartial.data?.state,"PARTIAL");
      assertEquivalent("ready",reachPartial,rawPartial);
      reference.set(name,reach);
    }
    await closeSession(reachCheck);
    await closeSession(rawCheck);
    await closeBrowser(preflight);

    const shared=config.mode==="raw-shared"?await launch():null;
    const active=await allFinished(Array.from({length:config.members},async()=>{
      const browser=shared??await launch();
      return {...await session(browser,config.mode),version:browser.version()};
    }));
    const ticksPerSecond=Number(execFileSync("getconf",["CLK_TCK"],{encoding:"utf8"}).trim());
    if(!Number.isSafeInteger(ticksPerSecond)||ticksPerSecond<=0)throw Error("Invalid CLK_TCK");
    const cpu=cpus();
    const environment={commit_sha:git("rev-parse","HEAD").toString().trim(),source_sha256:await sourceDigest(),
      node:process.version,chromium:active[0].version,hostname:hostname(),cpu_model:cpu[0]?.model,logical_cores:cpu.length};
    const samples=[],processSamples=[processSample(ticksPerSecond)];
    const histogram=config.mode==="reach"?monitorEventLoopDelay({resolution:10}):null;
    let scanError;
    const sampler=setInterval(()=>{
      try{processSamples.push(processSample(ticksPerSecond));}
      catch(error){scanError=error;}
    },250);
    histogram?.enable();
    try{
      for(let round=0;round<config.rounds;round++){
        // Use all fixture shapes in a fixed rotation. Start with the dense fixture
        // so a one-round run still measures the 6k-node observation.
        const name=cases[round%cases.length];
        await allFinished(active.map(async member=>{
          const memberSamples=new Map();
          const result=await segment(member,name,async(operation,perform)=>{
            const start=performance.now();
            let value;
            try{value=await perform();}
            catch{value={status:"HARNESS_ERROR"};}
            const error=resultError(operation,value);
            const sample={operation,fixture:name,ms:performance.now()-start,error};
            memberSamples.set(operation,sample);
            samples.push(sample);
            return value;
          });
          const expected=reference.get(name);
          for(const operation of Object.keys(result)){
            if(resultError(operation,result[operation]))continue;
            try{assertEquivalent(operation,expected[operation],result[operation]);}
            catch(error){
              const got=result[operation],data=got?.data??{};
              console.error(name,error.message.slice(0,300),JSON.stringify({status:got?.status,truncated:data.truncated,reason:data.reason,
                items:data.items?.length,state:data.state,render:data.render,scope:data.scope}));
              memberSamples.get(operation).error="EQUIVALENCE_MISMATCH";
            }
          }
        }));
        if(round+1<config.rounds)await delay(config.think_ms);
      }
    }finally{
      clearInterval(sampler);
      histogram?.disable();
    }
    processSamples.push(processSample(ticksPerSecond));
    if(scanError)throw scanError;
    const window={...accountWindow(processSamples,ticksPerSecond),sampling_interval_ms:250};
    return assembleRun(config,environment,samples,window,
      samples.some(sample=>sample.error==="EQUIVALENCE_MISMATCH")?"FAIL":"PASS",
      histogram?.count?histogram.percentile(99)/1e6:null);
  }catch(error){
    primary=error;
    throw error;
  }finally{
    const results=await Promise.allSettled([...sessions].map(closeSession));
    results.push(...await Promise.allSettled([...resources].map(closeBrowser)));
    if(fixture)results.push(...await Promise.allSettled([fixture.close()]));
    if(previousTmp===undefined)delete process.env.TMPDIR;
    else process.env.TMPDIR=previousTmp;
    await rm(scratch,{recursive:true,force:true});
    const failure=results.find(result=>result.status==="rejected");
    // A failure while cleaning up never hides the failure that ended the run.
    if(failure&&!primary)throw failure.reason;
  }
}

async function main(){
  const {out,json,help,...config}=parseOptions(process.argv.slice(2));
  if(help){
    console.log("Usage: npm run bench:equivalent -- --mode reach|raw|raw-shared --out DIR [--members N] [--rounds N] [--think-ms N] [--json]");
    return;
  }
  const directory=resolve(out);
  await mkdir(directory,{recursive:true});
  function path(mode){
    return join(directory,[mode,config.members,config.rounds,config.think_ms].join("-")+".json");
  }
  let report;
  try{
    report=await run(config,directory);
  }catch(error){
    if(json)await writeFile(path(config.mode),JSON.stringify({schema_version:1,config,status:"FAIL",
      error:error.message},null,2)+"\n");
    throw error;
  }
  async function peer(mode){
    if(config.mode===mode)return report;
    try{
      const saved=JSON.parse(await readFile(path(mode),"utf8"));
      return saved.status==="FAIL"?null:saved;
    }
    catch(error){if(error.code==="ENOENT")return null;throw error;}
  }
  const comparison=compareRuns(await peer("reach"),await peer("raw"));
  if(json)await writeFile(path(config.mode),JSON.stringify({...report,comparison},null,2)+"\n");
  console.table(operations.map(operation=>({operation,...report.operations[operation],
    reach_over_raw_p95:comparison.reach_over_raw_ms?.[operation].p95??null})));
  console.table([{mode:config.mode,members:config.members,wall_ms:report.window.wall_ms,
    cpu_seconds:report.window.cpu_seconds,average_cores:report.window.average_cores,errors:report.errors.count,
    arch_02:comparison.arch_02.status,arch_04:comparison.arch_04.status}]);
  // A limit that was measured and not kept is a failed run, like an error is. NOT_RUN is said and decides nothing.
  if(report.errors.count||[comparison.arch_02,comparison.arch_04].some(({status})=>status==="FAIL"))process.exitCode=1;
}

main().catch(error=>{
  console.error(error);
  process.exitCode=1;
});
