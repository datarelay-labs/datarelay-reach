// Real process, real Gateway listener, real Rust Core check: the launcher starts,
// serves OAuth metadata, anonymous denial and the owner console, and a stop
// signal exits cleanly and releases the port. Skipped when prerequisites
// (Rust native_execution build, Chromium, tmpfs, OpenSSL) are not present.
// This does not assert any DP login: that needs real product acceptance.
import {test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {createServer} from "node:net";
import {spawn} from "node:child_process";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {playwrightDeploymentPreflight} from "./deployment_config.mjs";

const origin="https://gateway.example.invalid";
const secret="runtime-owner-secret-0123456789-abcdef-xyz";
const pin="sha256//"+Buffer.alloc(32,5).toString("base64");

async function freePort(){
 const server=createServer();
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const {port}=server.address();
 await new Promise(resolve=>server.close(resolve));
 return port;
}
const call=(port,method,path,{headers={},body}={})=>new Promise((resolve,reject)=>{
 const req=http.request({host:"127.0.0.1",port,method,path,agent:false,headers:{...headers,...(body?{"content-type":"application/x-www-form-urlencoded","content-length":Buffer.byteLength(body)}:{})}},res=>{
   const chunks=[];res.on("data",chunk=>chunks.push(chunk));
   res.on("end",()=>resolve({status:res.statusCode,headers:res.headers,text:Buffer.concat(chunks).toString()}));
 });
 req.on("error",reject);req.end(body);
});

test("the launcher process serves the owner console on the real Gateway and stops cleanly on SIGTERM",{timeout:60000},async t=>{
 const port=await freePort();
 const config={version:1,mode:"personal",resource:origin+"/mcp",redirects:["https://client.example.invalid/callback"],port,maxSessions:1,
   rustProfile:process.env.ISOC_RUST_PROFILE==="release"?"release":"debug"};
 const ready=await playwrightDeploymentPreflight(config);
 if(!ready.prerequisites_ready)return t.skip("native runtime prerequisites are not installed here");
 const dir=await mkdtemp(join(tmpdir(),"isoc-launcher-runtime-"));
 let child;
 try{
   await writeFile(join(dir,"deployment.json"),JSON.stringify(config));
   await writeFile(join(dir,"target.json"),JSON.stringify({version:1,origin:"https://dp.example.invalid",pin,account:"runtime-test",captureSurfaces:["dashboard"]}));
   await writeFile(join(dir,"owner.secret"),secret+"\n",{mode:0o600});
   const script=fileURLToPath(new URL("./launcher.mjs",import.meta.url));
   child=spawn(process.execPath,[script,"--config",join(dir,"deployment.json"),"--target",join(dir,"target.json"),"--owner-secret-file",join(dir,"owner.secret")],{stdio:["ignore","pipe","pipe"]});
   let out="",err="";
   child.stdout.on("data",chunk=>{out+=chunk;});child.stderr.on("data",chunk=>{err+=chunk;});
   const exited=new Promise(resolve=>child.once("exit",(code,signal)=>resolve({code,signal})));
   for(let attempt=0;attempt<100&&!out.includes('"event":"started"');attempt++){
     await new Promise(resolve=>setTimeout(resolve,100));
     if(child.exitCode!==null)break;
   }
   assert.ok(out.includes('"event":"started"'),err||out);

   const anonymous=await call(port,"GET","/mcp");
   assert.equal(anonymous.status,401);
   const form=await call(port,"GET","/native-login/owner/");
   assert.equal(form.status,200);
   assert.match(form.text,/type="password"/);
   assert.equal((await call(port,"POST","/native-login/owner/session",{headers:{Origin:origin},body:"secret=wrong"})).status,403);
   const signedIn=await call(port,"POST","/native-login/owner/session",{headers:{Origin:origin},body:"secret="+encodeURIComponent(secret)});
   assert.equal(signedIn.status,303);
   const cookie=signedIn.headers["set-cookie"][0].split(";")[0];
   assert.match((await call(port,"GET","/native-login/owner/",{headers:{cookie}})).text,/Pending trusted logins/);
   // Human login ids are capabilities: no id works without the owner session.
   assert.equal((await call(port,"GET","/native-login/11111111-2222-3333-4444-555555555555/")).status,404);
   assert.equal((await call(port,"GET","/native-login/11111111-2222-3333-4444-555555555555/",{headers:{cookie}})).status,404);

   child.kill("SIGTERM");
   const result=await Promise.race([exited,new Promise((_,reject)=>setTimeout(()=>reject(Error("launcher did not stop")),15000))]);
   assert.deepEqual(result,{code:0,signal:null});
   assert.match(out,/"event":"shutdown","signal":"SIGTERM","exit_code":0/);
   assert.ok(!out.includes(secret)&&!err.includes(secret));
   await assert.rejects(call(port,"GET","/mcp"),/ECONNREFUSED/);
 }finally{
   if(child&&child.exitCode===null&&child.signalCode===null)child.kill("SIGKILL");
   await rm(dir,{recursive:true,force:true});
 }
});
