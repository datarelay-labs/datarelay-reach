import {test} from "node:test";
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {execFile} from "node:child_process";
import {mkdtemp,writeFile,symlink,chmod,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {startLauncher,readTarget,readOwnerSecret,diagnosticLogger} from "./launcher.mjs";

const secret="launcher-owner-secret-0123456789-abcdef";
const pin="sha256//"+Buffer.alloc(32,9).toString("base64");
const config={version:1,mode:"personal",resource:"https://gateway.example.invalid/mcp",redirects:["https://client.example.invalid/callback"],port:18546,maxSessions:1};
const target={version:1,origin:"https://dp.example.invalid",pin,account:"acct-1",captureSurfaces:["dashboard"]};
const settle=()=>new Promise(resolve=>setImmediate(resolve));

async function workspace(){
 const dir=await mkdtemp(join(tmpdir(),"isoc-launcher-"));
 const paths={dir,configPath:join(dir,"deployment.json"),targetPath:join(dir,"target.json"),ownerSecretPath:join(dir,"owner.secret")};
 await writeFile(paths.configPath,JSON.stringify(config));
 await writeFile(paths.targetPath,JSON.stringify(target));
 await writeFile(paths.ownerSecretPath,secret+"\n",{mode:0o600});
 return paths;
}
function fakes(){
 const lines=[],proc=new EventEmitter(),exits=[];
 proc.exit=code=>{exits.push(code);};
 const state={opened:0,closed:0};
 return {lines,proc,exits,state,log:line=>lines.push(line),
   preflight:async()=>({prerequisites_ready:true}),
   openRuntime:async(raw,{ownerChannel,onDiagnostic})=>{
     state.opened++;state.raw=raw;state.ownerChannel=ownerChannel;state.onDiagnostic=onDiagnostic;
     return {url:"https://gateway.example.invalid/mcp",close:async()=>{state.closed++;}};
   }};
}

test("launcher wires config, owner channel, runtime and graceful shutdown without logging the secret",async()=>{
 const paths=await workspace(),f=fakes();
 try{
   const started=await startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
   assert.equal(f.state.opened,1);
   assert.equal(f.state.raw.resource,config.resource);
   const channel=f.state.ownerChannel;
   assert.equal(channel.loginTtlMs,600000);
   assert.equal(channel.sessionTtlMs,1800000);
   assert.equal(await channel.ownerChannelReady(),true);
   assert.equal(typeof channel.router,"function");
   f.state.onDiagnostic({path:"/authorize",method:"GET",status:200,secret:"leak",code:"X"});
   const siteId="0ec26fb2-3843-4bf7-85f1-9bfd6e523ef6";
   for(const outcome of ["SAVED_HANDBACK","SAVED_IDLE","LOADED","NO_STATE","RESTORED","RESTORE_FAILED","SAVE_FAILED","CLOSED_CAPACITY","CLOSED_IDLE","UNLISTED"])
     f.state.onDiagnostic({kind:"session_state",outcome,site_id:siteId,secret:"leak"});
   f.state.onDiagnostic({kind:"session_state",outcome:"RESTORED",site_id:"not-an-id"});
   for(const [outcome,reason] of [["CLOSED_EXPIRED","UPSTREAM_EXPIRED"],["CLOSED_EXPIRED","UPSTREAM_SIGNED_OUT"],["CLOSED_CAPACITY","EVICTED"]])
     f.state.onDiagnostic({kind:"session_state",outcome,reason,site_id:siteId,
       cookie:"leak-cookie",origin:"https://leak.example/private",member_id:"leak-member"});
   // The shape of a stored sign-in: a fixed phase and trigger, numbers only. Names, values and anything else are dropped.
   const shape={cookies:3,session_only:1,persistent:2,http_only:1,secure:2,same_site_none:1,same_site_lax:1,same_site_strict:1,earliest_expiry_s:3600,origins:1,local_storage_keys:2};
   f.state.onDiagnostic({kind:"session_state_shape",phase:"saved",trigger:"handback",site_id:siteId,...shape,cookie_names:["sid"],secret:"leak",age_s:"x",
     session_storage_keys:2,indexeddb_databases:1,indexeddb_records:7,indexeddb_names:["db"]});
   f.state.onDiagnostic({kind:"session_state_shape",phase:"loaded",site_id:siteId,age_s:75,expired_cookies_dropped:2,...shape,cookies:-1,origins:1.5});
   f.state.onDiagnostic({kind:"session_state_shape",phase:"other",site_id:siteId,...shape});
   f.state.onDiagnostic({kind:"session_state_shape",phase:"saved",site_id:"not-an-id",...shape});
   // A sign-in link that could not open a browser: a fixed step and cause word; error text and unknown words never get through.
   f.state.onDiagnostic({kind:"site_open_failed",stage:"binding",cause:"allocator_config",message:"leak https://x.example/p",secret:"leak"});
   f.state.onDiagnostic({kind:"site_open_failed",stage:"prepare",cause:"tls_untrusted"});
   f.state.onDiagnostic({kind:"site_open_failed",stage:"binding",cause:"net::ERR_CERT leak"});
   f.state.onDiagnostic({kind:"site_open_failed",stage:"leak",cause:"other"});
   f.proc.emit("SIGTERM");
   await settle();
   assert.equal(f.state.closed,1);
   assert.deepEqual(f.exits,[0]);
   const output=f.lines.join("\n");
   assert.ok(!output.includes(secret)&&!output.includes("leak"));
   assert.deepEqual(JSON.parse(f.lines[1]),{event:"gateway",path:"/authorize",method:"GET",status:200,code:"X"});
   const states=f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="session_state");
   assert.deepEqual(states.map(row=>row.outcome),["SAVED_HANDBACK","SAVED_IDLE","LOADED","NO_STATE","RESTORED","RESTORE_FAILED","SAVE_FAILED","CLOSED_CAPACITY","CLOSED_IDLE","CLOSED_EXPIRED","CLOSED_EXPIRED","CLOSED_CAPACITY"]);
   assert.ok(states.every(row=>row.site_id===siteId&&Object.keys(row).length===(row.reason?4:3)));
   assert.deepEqual(states.slice(-3).map(({outcome,reason})=>[outcome,reason]),
     [["CLOSED_EXPIRED","UPSTREAM_EXPIRED"],["CLOSED_EXPIRED","UPSTREAM_SIGNED_OUT"],["CLOSED_CAPACITY","EVICTED"]]);
   assert.deepEqual(f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="session_state_shape"),[
    {event:"session_state_shape",phase:"saved",trigger:"handback",site_id:siteId,...shape,session_storage_keys:2,indexeddb_databases:1,indexeddb_records:7},
    {event:"session_state_shape",phase:"loaded",site_id:siteId,age_s:75,expired_cookies_dropped:2,...Object.fromEntries(Object.entries(shape).filter(([key])=>key!=="cookies"&&key!=="origins"))}]);
   assert.deepEqual(f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="site_open_failed"),[
    {event:"site_open_failed",stage:"binding",cause:"allocator_config"},{event:"site_open_failed",stage:"prepare",cause:"tls_untrusted"}]);
   assert.deepEqual(JSON.parse(f.lines[0]),{event:"started",mode:"personal",port:18546,max_sessions:1});
   assert.deepEqual(JSON.parse(f.lines.at(-1)),{event:"shutdown",signal:"SIGTERM",exit_code:0});
   started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("startup is refused for unready prerequisites, bad inputs and a non-private or weak owner secret",async()=>{
 const paths=await workspace();
 try{
   const run=(patch={},extra={})=>{const f=fakes();return startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime,...patch,...extra}).then(()=>f,error=>Object.assign(error,{fakes:f}));};
   const unready=await run({preflight:async()=>({prerequisites_ready:false})});
   assert.equal(unready.code,"PREREQUISITES_NOT_READY");
   assert.equal(unready.fakes.state.opened,0);

   await chmod(paths.ownerSecretPath,0o644);
   assert.equal((await run()).code,"OWNER_SECRET_FILE_NOT_PRIVATE");
   await chmod(paths.ownerSecretPath,0o600);
   await writeFile(paths.ownerSecretPath,"short\n",{mode:0o600});
   assert.equal((await run()).code,"OWNER_SECRET_INVALID");
   await writeFile(paths.ownerSecretPath,secret,{mode:0o600});

   const link=join(paths.dir,"link.secret");
   await symlink(paths.ownerSecretPath,link);
   assert.equal((await run({ownerSecretPath:link})).code,"INVALID_LAUNCHER_INPUT");
   assert.equal((await run({targetPath:join(paths.dir,"missing.json")})).code,"INVALID_LAUNCHER_INPUT");
   await writeFile(paths.targetPath,JSON.stringify({...target,extra:true}));
   assert.equal((await run()).code,"INVALID_LAUNCHER_INPUT");
   await writeFile(paths.targetPath,JSON.stringify({...target,pin:"sha256//bad"}));
   assert.equal((await run()).code,"INVALID_LAUNCHER_INPUT");
   await writeFile(paths.targetPath,JSON.stringify({...target,version:2}));
   assert.equal((await run()).code,"INVALID_LAUNCHER_INPUT");
   await writeFile(paths.configPath,JSON.stringify({...config,port:80}));
   await writeFile(paths.targetPath,JSON.stringify(target));
   assert.equal((await run()).code,"INVALID_DEPLOYMENT_CONFIG");
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("a runtime start failure closes the owner channel and reports only a code",async()=>{
 const paths=await workspace(),f=fakes();
 let channel;
 try{
   await assert.rejects(startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,
     openRuntime:async(_raw,{ownerChannel})=>{channel=ownerChannel;throw Object.assign(Error("token-abc"),{code:"TRUSTED_LOGIN_CONTROLLER_NOT_READY"});}}),
     error=>error.code==="TRUSTED_LOGIN_CONTROLLER_NOT_READY"&&!error.message.includes("token-abc"));
   assert.equal(await channel.ownerChannelReady(),false);
   assert.equal(f.proc.listenerCount("SIGTERM"),0);
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("readers enforce size, file type and diagnostics drop unknown fields; the CLI fails closed",async()=>{
 const paths=await workspace();
 try{
   await writeFile(paths.targetPath,"x".repeat(5000));
   await assert.rejects(readTarget(paths.targetPath),{code:"INVALID_LAUNCHER_INPUT"});
   await assert.rejects(readOwnerSecret(paths.dir),{code:"INVALID_LAUNCHER_INPUT"});
   const lines=[];
   diagnosticLogger(line=>lines.push(line))({path:"p".repeat(200),status:1.5,cookie:"c"});
   assert.deepEqual(JSON.parse(lines[0]),{event:"gateway",path:"p".repeat(64)});
   const script=fileURLToPath(new URL("./launcher.mjs",import.meta.url));
   for(const args of [[],["--config",paths.configPath],["--config",paths.configPath,"--config",paths.configPath,"--target",paths.targetPath]]){
     const result=await new Promise(resolve=>execFile(process.execPath,[script,...args],{timeout:10000},(error,stdout,stderr)=>resolve({code:error?.code,stdout,stderr})));
     assert.equal(result.code,1);
     assert.equal(result.stdout,"");
     assert.deepEqual(JSON.parse(result.stderr),{event:"startup_failed",code:"INVALID_LAUNCHER_INPUT"});
   }
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("C19 concurrent registered session diagnostics record only site ID and count",()=>{
 const lines=[],log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 const site_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
 log({kind:"concurrent_site_sessions",site_id,count:2,member:"fixture",cookie:"fixture"});
 log({kind:"concurrent_site_sessions",site_id,count:1});
 log({kind:"concurrent_site_sessions",site_id:"invalid",count:2});
 assert.deepEqual(lines,[{event:"concurrent_site_sessions",site_id,count:2}]);
});

test("client metadata discovery diagnostics log the reason only",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(line));
 log({kind:"client_metadata",reason:"address_forbidden",address:"10.0.0.1",document:{client_secret:"x"},url:"https://c.invalid/x"});
 log({kind:"client_metadata",reason:"r".repeat(200)});
 assert.deepEqual(JSON.parse(lines[0]),{event:"client_metadata",reason:"address_forbidden"});
 assert.deepEqual(JSON.parse(lines[1]),{event:"client_metadata",reason:"r".repeat(64)});
});

test("MCP boundary rejections log the status and a fixed reason name",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(line));
 log({status:429,reason:"capacity",token:"secret"});
 log({status:401,reason:"x".repeat(200)});
 assert.deepEqual(JSON.parse(lines[0]),{event:"gateway",status:429,reason:"capacity"});
 assert.equal(JSON.parse(lines[1]).reason,"x".repeat(64));
});

test("login renderer diagnostics log only the fixed milestones and elapsed time",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 log({kind:"login_render",reason:"document_committed",ms:150,url:"https://fixture.invalid/login?secret=fixture"});
 log({kind:"login_render",reason:"dom_content_loaded",ms:440,cookie:"fixture"});
 log({kind:"login_render",reason:"unreviewed",ms:42});
 log({kind:"login_render",reason:"document_committed",ms:-1});
 assert.deepEqual(lines,[{event:"login_render",reason:"document_committed",ms:150},
   {event:"login_render",reason:"dom_content_loaded",ms:440}]);
});

test("refused OAuth refreshes are journaled with a fixed reason and client kind only",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 const secret={token:"fixture-private-token",client_id:"fixture-private-client",owner:"fixture-private-owner",url:"https://fixture.invalid/?secret=fixture"};
 log({kind:"oauth_refresh",reason:"unknown_token",client_kind:"registered",...secret});
 log({kind:"oauth_refresh",reason:"ended_expired",client_kind:"metadata_document",...secret});
 log({kind:"oauth_refresh",reason:"native_timeout",client_kind:"other-client-name",...secret});
 log({kind:"oauth_refresh",reason:"replayed_after_restart",client_kind:"registered",...secret});
 log({kind:"oauth_refresh",reason:"fixture-private-reason",client_kind:"registered",...secret});
 log({kind:"oauth_refresh",client_kind:"registered"});
 assert.deepEqual(lines,[{event:"oauth_refresh",reason:"unknown_token",client_kind:"registered"},
   {event:"oauth_refresh",reason:"ended_expired",client_kind:"metadata_document"},
   {event:"oauth_refresh",reason:"native_timeout"},
   {event:"oauth_refresh",reason:"replayed_after_restart",client_kind:"registered"}]);
 assert.equal(JSON.stringify(lines).includes("fixture-private"),false);
});

test("OAuth state diagnostics log only a fixed outcome and a count",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 log({kind:"oauth_state",outcome:"RESTORED",grants:2,token:"fixture-private-token",path:"/var/lib/fixture-private"});
 log({kind:"oauth_state",outcome:"REJECTED",grants:0});
 log({kind:"oauth_state",outcome:"SAVE_FAILED",grants:-1});
 log({kind:"oauth_state",outcome:"fixture-private-outcome",grants:1});
 assert.deepEqual(lines,[{event:"oauth_state",outcome:"RESTORED",grants:2},{event:"oauth_state",outcome:"REJECTED",grants:0},{event:"oauth_state",outcome:"SAVE_FAILED"}]);
 assert.equal(JSON.stringify(lines).includes("fixture-private"),false);
});

test("transport diagnostics retain only fixed phase, failure category and duration",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 const secrets={body:"fixture-private-payload",host:"fixture-private-origin",error:"fixture-private-error"};
 log({kind:"mcp_transport",phase:"body",reason:"response_incomplete",ms:45,method:"GET",headers_sent:true,...secrets});
 log({kind:"mcp_transport",phase:"rpc",reason:"response_incomplete",ms:7,method:"fixture-private-method",headers_sent:"fixture-private",...secrets});
 log({kind:"mcp_transport",phase:"socket",reason:"connection_reset",...secrets});
 log({kind:"browser_relay",phase:"upstream",reason:"connection_reset",ms:30,...secrets});
 log({kind:"browser_relay",phase:"proxy",reason:"destination_denied",ms:1,...secrets});
 log({kind:"browser_relay",phase:"proxy",reason:"fixture-private",ms:1,...secrets});
 log({kind:"mcp_transport",phase:"fixture-private",reason:"response_incomplete",ms:45});
 assert.deepEqual(lines,[{event:"mcp_transport",phase:"body",reason:"response_incomplete",ms:45,method:"GET",headers_sent:true},
   {event:"mcp_transport",phase:"rpc",reason:"response_incomplete",ms:7},
   {event:"mcp_transport",phase:"socket",reason:"connection_reset"},
   {event:"browser_relay",phase:"upstream",reason:"connection_reset",ms:30},
   {event:"browser_relay",phase:"proxy",reason:"destination_denied",ms:1}]);
});

test("MCP session and tool-list diagnostics keep only fixed reasons, tool names and short digests",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 log({kind:"mcp_session",reason:"superseded",token:"fixture-secret",owner:"fixture-owner"});
 log({kind:"mcp_session",reason:"fixture-secret"});
 log({kind:"mcp_tools",digest:"0123456789abcdef",cookie:"fixture-secret",tools:[
   {name:"browser_observe",digest:"0123456789",schema:"fixture-secret"},{name:"Bad Name",digest:"0123456789"},
   {name:"browser_scroll",digest:"not-a-digest"},{name:"fixture-secret",digest:"0123456789"}]});
 assert.deepEqual(lines,[{event:"mcp_session",reason:"superseded"},
   {event:"mcp_tools",count:1,digest:"0123456789abcdef",tools:["browser_observe:0123456789"]}]);
});

test("per-call cost diagnostics: session and token steps carry a duration, a token limit names only its scope",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 log({kind:"mcp_session",reason:"initialized",ms:41,token:"fixture-secret"});
 log({kind:"mcp_session",reason:"superseded",ms:-1});
 log({kind:"mcp_session",reason:"closed",ms:1.5});
 log({path:"/token",method:"POST",status:200,ms:12,cookie:"fixture-secret"});
 log({kind:"oauth_token_limit",scope:"connection",limit:600,window_seconds:900,retry_after_seconds:31,client_id:"fixture-secret",token:"fixture-secret"});
 log({kind:"oauth_token_limit",scope:"fixture-secret",limit:1});
 assert.deepEqual(lines,[{event:"mcp_session",reason:"initialized",ms:41},{event:"mcp_session",reason:"superseded"},{event:"mcp_session",reason:"closed"},
   {event:"gateway",path:"/token",method:"POST",status:200,ms:12},
   {event:"oauth_token_limit",scope:"connection",limit:600,window_seconds:900,retry_after_seconds:31}]);
 assert.doesNotMatch(JSON.stringify(lines),/fixture-secret/u);
});

test("tool outcome diagnostics keep only a client label, a tool name, a status code, a duration and an allowlisted reason",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 const secrets={url:"https://fixture-secret.invalid/x",text:"fixture-secret",owner:"fixture-owner"};
 log({kind:"mcp_call",client:"openai-mcp",tool:"browser_act_ref",status:"STALE_REFERENCE",reason:"link_changed",ms:42,...secrets});
 log({kind:"mcp_call",tool:"site_list",status:"OK",reason:"fixture-secret",ms:3,...secrets});
 log({kind:"mcp_call",client:"Bad Client!",tool:"browser_observe",status:"OK",ms:1});
 log({kind:"mcp_call",client:"x".repeat(33),tool:"browser_observe",status:"OK"});
 log({kind:"mcp_call",tool:"Bad Tool",status:"OK",ms:1});
 log({kind:"mcp_call",tool:"browser_observe",status:"fixture secret text",ms:1});
 log({kind:"mcp_call",tool:"browser_observe",status:"OK",ms:-5});
 log({kind:"mcp_tools",client:"openai-mcp",digest:"0123456789abcdef",tools:[{name:"browser_observe",digest:"0123456789"}]});
 log({kind:"mcp_tools",client:"Bad Client!",digest:"0123456789abcdef",tools:[]});
 assert.deepEqual(lines,[
   {event:"mcp_call",client:"openai-mcp",tool:"browser_act_ref",status:"STALE_REFERENCE",reason:"link_changed",ms:42},
   {event:"mcp_call",tool:"site_list",status:"OK",ms:3},
   {event:"mcp_call",tool:"browser_observe",status:"OK",ms:1},
   {event:"mcp_call",tool:"browser_observe",status:"OK"},
   {event:"mcp_call",tool:"browser_observe",status:"OK"},
   {event:"mcp_tools",client:"openai-mcp",count:1,digest:"0123456789abcdef",tools:["browser_observe:0123456789"]},
   {event:"mcp_tools",count:0,digest:"0123456789abcdef",tools:[]}]);
});

test("browser policy denials log only the fixed mode and request category",()=>{
 const lines=[];const log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 log({kind:"native_policy",reason:"denied",mode:"HUMAN",category:"render",path:"/fixture-secret",cookie:"c"});
 log({kind:"native_policy",reason:"denied",mode:"fixture-secret",category:"render"});
 log({kind:"native_policy",reason:"denied",mode:"HUMAN",category:"fixture-secret"});
 assert.deepEqual(lines,[{event:"native_policy",reason:"denied",mode:"HUMAN",category:"render"}]);
});


test("per-binding request diagnostics separate relay policy from upstream HTTP and redact unknown paths",async()=>{
 const {createRequestDiagnostics}=await import("../browser/request_diagnostics.mjs");
 const lines=[],log=diagnosticLogger(line=>lines.push(JSON.parse(line)));
 const {createRequestPathLabel,isRequestPathLabel}=await import("../browser/dp_request_labels.mjs");
 const emit=createRequestDiagnostics(log,{successLimit:1,errorLimit:3,labelPath:createRequestPathLabel(),validPath:isRequestPathLabel});
 const request={url:new URL("https://private-fixture.invalid/api/software_version?token=private-value"),method:"GET",fetchDest:"empty",fetchSite:"same-origin",body:Buffer.from("private-body")};
 const record=(changes={})=>emit({request,mode:"HUMAN_VERIFIED",source:"policy",reason:"denied",status:403,ms:2,...changes});
 record();record();
 record({source:"upstream",reason:"http",status:403});
 const unknown={...request,url:new URL("https://private-fixture.invalid/tenant/private-identifier?secret=private-query")};
 record({request:unknown});
 record({request:{...unknown,url:new URL("https://private-fixture.invalid/another-private")}}); // error budget exhausted
 record({mode:"AI",source:"upstream",reason:"http",status:200});
 record({mode:"AI",source:"upstream",reason:"http",status:201}); // success budget exhausted
 assert.equal(lines.length,4);
 assert.deepEqual(lines.map(({source,status,mode})=>[source,status,mode]),[
  ["policy",403,"HUMAN_VERIFIED"],["upstream",403,"HUMAN_VERIFIED"],
  ["policy",403,"HUMAN_VERIFIED"],["upstream",200,"AI"]]);
 assert.equal(lines[0].path,"/api/software_version");
 assert.match(lines[2].path,/^route:[a-f0-9]{24}$/u);
 assert.equal(new Set(lines.map(x=>x.binding)).size,1);
 assert.doesNotMatch(JSON.stringify(lines),/private|token|secret/);
 log({kind:"browser_request",...lines[0],path:"/private-leak",body:"private-leak"});
 assert.equal(lines.length,4);
});

test("post-login evidence has its own bounded budget and repeated failures still reach readiness",async()=>{
 const {createRequestDiagnostics}=await import("../browser/request_diagnostics.mjs");
 const logs=[],failures=[];
 const emit=createRequestDiagnostics(e=>logs.push(e),{successLimit:1,errorLimit:1,onFailure:e=>failures.push(e)});
 const send=(mode,path,status)=>emit({request:{url:new URL(path,"https://fixture.invalid"),
   method:"GET",fetchDest:"empty",fetchSite:"same-origin"},mode,source:"upstream",reason:"http",status,ms:1});
 for(const mode of ["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI"]){
   send(mode,"/private/a?token=secret",200);send(mode,"/private/b",200);
   send(mode,"/api/software_version",403);send(mode,"/api/software_version",403);
   send(mode,"/private/c",502);
 }
 assert.equal(logs.length,10);
 assert.equal(failures.length,15);
 assert.deepEqual(logs.filter(e=>e.mode==="AI").map(e=>e.status),[200,403]);
 assert.deepEqual(failures.filter(e=>e.mode==="AI").map(e=>e.status),[403,403,502]);
 // A failure names its request by method, destination, route label and duration, in the journal's words; never a URL.
 assert.ok(failures.every(e=>Object.keys(e).sort().join(",")==="category,destination,method,mode,ms,path,source,status"));
 assert.ok(failures.every(e=>e.method==="GET"&&e.destination==="empty"&&(e.path==="/api/software_version"||/^route:[a-f0-9]{24}$/u.test(e.path))));
 assert.doesNotMatch(JSON.stringify(logs)+JSON.stringify(failures),/token|secret|private/);
});

test("a refusal from the upstream says what kind of answer it was, in one fixed word, and nothing it contained",async()=>{
 const {createRequestDiagnostics}=await import("../browser/request_diagnostics.mjs");
 const logs=[],failures=[];
 const emit=createRequestDiagnostics(e=>logs.push(e),{onFailure:e=>failures.push(e)});
 const send=(path,reply,status=403)=>emit({request:{url:new URL(path,"https://fixture.invalid"),method:"GET",fetchDest:"empty",fetchSite:"same-origin"},
   mode:"AI",source:"upstream",reason:"http",status,reply,ms:1});
 send("/api/software_version","json");
 send("/api/software_version","html");
 send("/api/software_version","<script>alert(1)</script>");
 send("/api/software_version",undefined);
 assert.deepEqual(failures.map(e=>e.reply),["json","html",undefined,undefined]);
 assert.deepEqual(logs.map(e=>e.reply),["json","html",undefined]);
 assert.doesNotMatch(JSON.stringify(logs)+JSON.stringify(failures),/script|alert/);
});

test("a NO_STATE line carries only a reason from the fixed vocabulary, and no other outcome carries one",async()=>{
 const paths=await workspace(),f=fakes();
 try{
   const started=await startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
   const site_id="0ec26fb2-3843-4bf7-85f1-9bfd6e523ef6";
   for(const reason of ["ABSENT","EXPIRED","EMPTY","INVALID_FORMAT","NATIVE_EXPIRED","https://leak.example/?token=x",42,undefined])
     f.state.onDiagnostic({kind:"session_state",outcome:"NO_STATE",site_id,reason});
   f.state.onDiagnostic({kind:"session_state",outcome:"RESTORED",site_id,reason:"ABSENT"});
   f.proc.emit("SIGTERM");
   await settle();
   const rows=f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="session_state");
   assert.deepEqual(rows.map(row=>row.reason),["ABSENT","EXPIRED","EMPTY","INVALID_FORMAT","NATIVE_EXPIRED",undefined,undefined,undefined,undefined]);
   assert.ok(!f.lines.join("\n").includes("leak.example"));
   started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("a RESTORE_FAILED line carries only the refusing step from the fixed vocabulary, and no other outcome carries one",async()=>{
 const paths=await workspace(),f=fakes();
 try{
   const started=await startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
   const site_id="0ec26fb2-3843-4bf7-85f1-9bfd6e523ef6";
   const known=["expired","apply_failed","load_failed","sign_in_form","not_authenticated","identity_mismatch","user_read_failed","identity_unbound",
     "binding_mismatch","proof_error","proof_origin","proof_page_closed","proof_response_type","proof_auth_state","proof_upstream","proof_build","proof_navigated","proof_parse","not_human_phase","handback_refused","not_ready","restore_error","revoke_refused","phase_changed","not_settled","identity_unverified","identity_changed","recheck_unverified","recheck_changed","handback_error",
     "handback_revoke_error","handback_identity_error","handback_tabs_error","handback_activate_error"];
   for(const reason of [...known,"handback_unknown_error","Error: token abc","https://leak.example/",7,undefined])
     f.state.onDiagnostic({kind:"session_state",outcome:"RESTORE_FAILED",site_id,reason});
   f.state.onDiagnostic({kind:"session_state",outcome:"RESTORED",site_id,reason:"expired"});
   f.proc.emit("SIGTERM");
   await settle();
   const rows=f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="session_state");
   assert.deepEqual(rows.map(row=>row.reason),[...known,undefined,undefined,undefined,undefined,undefined,undefined]);
   assert.ok(!f.lines.join("\n").includes("leak.example")&&!f.lines.join("\n").includes("token abc"));
   started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("a CLOSED_ERROR line carries only a failing-step word from the fixed vocabulary",async()=>{
 const paths=await workspace(),f=fakes();
 try{
   const started=await startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
   const site_id="0ec26fb2-3843-4bf7-85f1-9bfd6e523ef6";
   const known=["binding_failed","cancelled","binding_unsupported","handback_refused","readiness_unknown","verify_error","profile_unavailable",
     "restore_not_ready","open_failed","adopt_not_ready","adopt_error","reauth_handback_failed","reauth_failed"];
   for(const reason of [...known,"Error: token abc","https://leak.example/",7,undefined])
     f.state.onDiagnostic({kind:"session_state",outcome:"CLOSED_ERROR",site_id,reason});
   f.state.onDiagnostic({kind:"session_state",outcome:"CLOSED_IDLE",site_id,reason:"verify_error"});
   f.proc.emit("SIGTERM");
   await settle();
   const rows=f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="session_state");
   assert.deepEqual(rows.map(row=>row.reason),[...known,undefined,undefined,undefined,undefined,undefined]);
   assert.ok(!f.lines.join("\n").includes("leak.example")&&!f.lines.join("\n").includes("token abc"));
   started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("LOGIN_REQUIRED journals a fixed reason and omits member and session data",async()=>{
 const paths=await workspace(),f=fakes();
 try{
   const started=await startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
   const site_id="0ec26fb2-3843-4bf7-85f1-9bfd6e523ef6";
   const reasons=["ABSENT","EXPIRED","NATIVE_EXPIRED","LOGOUT","FORCE","sign_in_form","binding_failed"];
   for(const reason of [...reasons,"https://private.invalid/"])
     f.state.onDiagnostic({kind:"session_state",outcome:"LOGIN_REQUIRED",site_id,reason,member:"private",cookies:["private"]});
   f.proc.emit("SIGTERM");
   await settle();
   const rows=f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="session_state");
   assert.deepEqual(rows,[...reasons.map(reason=>({event:"session_state",outcome:"LOGIN_REQUIRED",site_id,reason})),
     {event:"session_state",outcome:"LOGIN_REQUIRED",site_id}]);
   started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("C21 browser observation and cleanup diagnostics log fixed words only",()=>{
 const events=[],log=diagnosticLogger(line=>events.push(JSON.parse(line)));
 const site_id="12345678-aaaa-bbbb-cccc-1234567890ab";
 log({kind:"browser_observation",reason:"projection_failed",detail:"private"});
 log({kind:"browser_observation",reason:"private"});
 log({kind:"session_state",outcome:"CLEANUP_INCOMPLETE",reason:"CLEANUP_TIMEOUT",site_id,detail:"private"});
 assert.deepEqual(events,[
   {event:"browser_observation",reason:"projection_failed"},
   {event:"session_state",outcome:"CLEANUP_INCOMPLETE",reason:"CLEANUP_TIMEOUT",site_id}
 ]);
});

test("C30 a RESTORE_UNAVAILABLE line carries only an open-failure cause word",async()=>{
 const paths=await workspace(),f=fakes();
 try{
   const started=await startLauncher({...paths,log:f.log,processHandle:f.proc,preflight:f.preflight,openRuntime:f.openRuntime});
   const site_id="0ec26fb2-3843-4bf7-85f1-9bfd6e523ef6";
   for(const reason of ["navigation_timeout","navigation_network","page.goto: Timeout 15000ms exceeded https://leak.example/",undefined])
     f.state.onDiagnostic({kind:"session_state",outcome:"RESTORE_UNAVAILABLE",site_id,reason});
   f.proc.emit("SIGTERM");
   await settle();
   const rows=f.lines.map(line=>JSON.parse(line)).filter(row=>row.event==="session_state");
   assert.deepEqual(rows.map(row=>[row.outcome,row.reason]),[["RESTORE_UNAVAILABLE","navigation_timeout"],["RESTORE_UNAVAILABLE","navigation_network"],
     ["RESTORE_UNAVAILABLE",undefined],["RESTORE_UNAVAILABLE",undefined]]);
   assert.ok(!f.lines.join("\n").includes("leak.example"));
   started.shutdown.dispose();
 }finally{await rm(paths.dir,{recursive:true,force:true});}
});

test("C35 timing journal keeps only allowlisted nonnegative integer durations",()=>{
 const records=[],log=diagnosticLogger(line=>records.push(JSON.parse(line)));
 const phases={page_settle:3000,ready_wait:100,settle_requests:1000,settle_request_quiet:400,
  settle_content:500,settle_deferred:300,settle_quiet:200,settle_witness:100};
 const event={kind:"mcp_call_timing",tool:"browser_act_point",status:"OK",
  correlation_id:"12345678-1234-1234-1234-123456789abc"};
 log({...event,phase_ms:{...phases,settle_unknown:100,dom_read:"private",capture_encode:-1,artifact_store:1.5}});
 assert.deepEqual(records[0].phase_ms,phases);
});
