import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:net";
import {mkdtemp,writeFile,symlink,rm,readFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {validateDeploymentConfig,readDeploymentConfig,deploymentPreflight,openConfiguredNativeRuntime} from "./deployment_config.mjs";
const base={version:1,mode:"personal",resource:"https://gateway.example.invalid/mcp",redirects:["https://client.example.invalid/callback"],port:18546,maxSessions:1};
test("shared deployment configuration rejects unknown fields, invalid resource and capacity",()=>{
 const c=validateDeploymentConfig(base);assert.ok(Object.isFrozen(c)&&Object.isFrozen(c.redirects));
 assert.equal(validateDeploymentConfig({...base,mode:"central",maxSessions:20}).maxSessions,20);
 for(const x of [{password:"fixture"},{mode:"other"},{version:2},{maxSessions:2},{port:0},{resource:"http://gateway.example.invalid/mcp"},{resource:"https://gateway.example.invalid/mcp?"},{redirects:["http://external.example.invalid/callback"]},{maxSessions:0}]){
  assert.throws(()=>validateDeploymentConfig({...base,...x}),{code:"INVALID_DEPLOYMENT_CONFIG"});
 }
});
test("configuration loader rejects nonregular, oversized and malformed files",async()=>{
 const d=await mkdtemp(join(tmpdir(),"isoc-config-"));
 try{
  const p=join(d,"valid.json");await writeFile(p,JSON.stringify(base));
  assert.deepEqual(await readDeploymentConfig(p),base);
  const link=join(d,"link.json");await symlink(p,link);
  await assert.rejects(readDeploymentConfig(link),{code:"INVALID_DEPLOYMENT_CONFIG"});
  await assert.rejects(readDeploymentConfig(d),{code:"INVALID_DEPLOYMENT_CONFIG"});
  await writeFile(p," ".repeat(8193));
  await assert.rejects(readDeploymentConfig(p),{code:"INVALID_DEPLOYMENT_CONFIG"});
  await writeFile(p,"{");
  await assert.rejects(readDeploymentConfig(p),{code:"INVALID_DEPLOYMENT_CONFIG"});
 }finally{await rm(d,{recursive:true,force:true});}
});
test("deployment preflight detects occupied port without changing service and never claims login",async()=>{
 const s=createServer();await new Promise(r=>s.listen(0,"127.0.0.1",r));const port=s.address().port;
 try{
  const result=await deploymentPreflight({...base,port});
  assert.equal(result.loopback_port_available,false);assert.equal(result.prerequisites_ready,false);assert.equal(result.native_login_verified,false);assert.equal(s.listening,true);
 }finally{await new Promise(r=>s.close(r));}
 assert.equal((await deploymentPreflight({...base,port})).loopback_port_available,true);
 await assert.rejects(openConfiguredNativeRuntime({...base,port}),{code:"TRUSTED_LOGIN_CONTROLLER_REQUIRED"});
});

test("development ingress candidate matches the dedicated runtime port and resource",async()=>{
 const root=new URL("../../deploy/",import.meta.url);
 const config=validateDeploymentConfig(JSON.parse(await readFile(new URL("dev/dp.example.json",root),"utf8")));
 const ingress=await readFile(new URL("dev/dp.isoc.ooo.conf",root),"utf8");
 assert.equal(config.mode,"central");
 assert.equal(config.resource,"https://dp.isoc.ooo/mcp");
 const ports=[...ingress.matchAll(/127[.]0[.]0[.]1:([0-9]+)/g)].map(m=>Number(m[1]));
 assert.deepEqual(ports,[config.port,config.port]);
 for(const name of ["personal.example.json","central.example.json"]){
  const other=validateDeploymentConfig(JSON.parse(await readFile(new URL(name,root),"utf8")));
  assert.notEqual(config.port,other.port);
 }
 assert.notEqual(config.port,18545);
});
