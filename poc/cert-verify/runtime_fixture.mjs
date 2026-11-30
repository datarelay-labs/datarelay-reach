// Credential-free actual Electron native TLS callback proof. Never logs certificates.
import {app,BrowserWindow,session} from "electron";
import {createVerifier} from "./verifier.mjs";
import {openNativeBinding} from "./native_binding.mjs";
import {verifyGatewayFixture} from "./gateway_fixture.mjs";
import {verifyRustProofFixture} from "./rust_proof_fixture.mjs";
import {verifyNativePregrant} from "./native_pregrant_fixture.mjs";
import {openRustExecution} from "./native_execution.mjs";
import {verifyMemorySessions} from "./memory_session_fixture.mjs";
import {createServer} from "node:https";
import {execFileSync} from "node:child_process";
import {readFileSync} from "node:fs";
import {join} from "node:path";
import {createHash,X509Certificate,randomUUID} from "node:crypto";
const work=process.env.ISOC_CERT_FIXTURE_WORK;
if(!work||!work.startsWith("/dev/shm/isoc-cert-runtime."))throw Error("Private fixture workspace required");
app.setPath("userData",join(work,"user"));
app.setPath("sessionData",join(work,"sessions"));
app.commandLine.appendSwitch("disable-background-networking");
app.commandLine.appendSwitch("no-proxy-server");
app.enableSandbox();
app.on("window-all-closed",()=>{});
let server,foreign;
async function probe(origin,pin,path="/"){
 const policy=createVerifier(origin,pin),ses=session.fromPartition("cert-"+randomUUID(),{cache:false});
 let calls=0,matched=0,denied=0,normalTrust=0,httpStatus=null,anonymous=null;
 ses.setCertificateVerifyProc((r,cb)=>{
   calls++;if(r.errorCode===0)normalTrust++;const v=policy.decision(r);if(v===-2)denied++;else matched++;cb(v);
 });
 ses.webRequest.onBeforeRequest((d,cb)=>cb({cancel:!policy.allows(d.url)||!["GET","HEAD"].includes(d.method)}));
 ses.webRequest.onCompleted(d=>{if(d.resourceType==="mainFrame"&&d.url===origin+path)httpStatus=d.statusCode;});
 ses.setPermissionRequestHandler((_wc,_permission,cb)=>cb(false));
 ses.setPermissionCheckHandler(()=>false);
 ses.on("will-download",e=>e.preventDefault());
 const w=new BrowserWindow({show:false,webPreferences:{session:ses,sandbox:true,contextIsolation:true,nodeIntegration:false,webSecurity:true,devTools:false}});
 w.webContents.setWindowOpenHandler(()=>({action:"deny"}));
 w.webContents.on("will-navigate",(e,url)=>{if(!policy.allows(url))e.preventDefault();});
 let success=false;
 try{
   await w.loadURL(origin+path);success=true;
   if(path==="/auth/is_authenticated")anonymous=await w.webContents.executeJavaScript(
      '(()=>{try{return JSON.parse(document.body.innerText).isAuthenticated===false}catch{return false}})()');
 }catch{}
 finally{w.destroy();await ses.closeAllConnections();await ses.clearStorageData();await ses.clearCache();}
 return {success,calls,matched,denied,normalTrust,httpStatus,anonymous};
}
function generate(n){
 const key=join(work,n+".key"),cert=join(work,n+".pem");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=fixture.invalid","-keyout",key,"-out",cert],{stdio:"ignore"});
 const data=readFileSync(cert),pin="sha256//"+createHash("sha256").update(new X509Certificate(data).publicKey.export({type:"spki",format:"der"})).digest("base64");
 return {key:readFileSync(key),cert:data,pin};
}
// Exercise the actual native allocation against a stalled synthetic HTTPS
// navigation. No product target, account credentials or session is involved.
async function verifyAllocationCancellation(cert){
 let requests=0,arrived;
 const firstRequest=new Promise(resolve=>{arrived=resolve;});
 const stalled=createServer({key:cert.key,cert:cert.cert},(_req,_res)=>{
   requests++;arrived(); // Deliberately leave navigation pending.
 });
 await new Promise(resolve=>stalled.listen(0,"127.0.0.1",resolve));
 const origin="https://127.0.0.1:"+stalled.address().port;
 const before=BrowserWindow.getAllWindows().length;
 const early=new AbortController(),active=new AbortController();
 let timer;
 const deadline=(p)=>Promise.race([p,new Promise((_,reject)=>{
   timer=setTimeout(()=>reject(Error("Allocation cancellation deadline")),5000);
 })]).finally(()=>clearTimeout(timer));
 const open=signal=>openNativeBinding({origin,pin:cert.pin,account:"fixture-user",readOnly:true,signal});
 const outcome=p=>p.then(async b=>{await b.dispose();return false;},e=>e.message!=="Native allocation cleanup incomplete");
 try{
   early.abort();
   const preaborted=await outcome(open(early.signal))&&requests===0&&BrowserWindow.getAllWindows().length===before;
   const pending=outcome(open(active.signal));
   await deadline(firstRequest);
   active.abort();
   const in_flight=await deadline(pending);
   const windows_released=BrowserWindow.getAllWindows().length===before;
   return {preaborted,in_flight,windows_released,pass:preaborted&&in_flight&&windows_released};
 }finally{
   active.abort();stalled.closeAllConnections();
   await new Promise(resolve=>stalled.close(resolve));
 }
}
async function main(){
try{
 await app.whenReady();
 if(process.env.ISOC_MEMORY_SESSION_FIXTURE==="1"){const report=await verifyMemorySessions();console.log(JSON.stringify(report));if(!report.pass)process.exitCode=1;return;}
 if(process.env.ISOC_NATIVE_EXECUTION_FIXTURE==="1"){
   const b=await openNativeBinding({origin:"https://remote.isoc.ooo:6002",pin:"sha256//S/tCRfR+wX9Nb97J9qu/TbEC1lcyWws9sH98AzwMQgg=",account:"admin",readOnly:true,roleAcceptance:true});
   let backend;
   try{
     const certificate_verified=b.stats().verified>0,native_protected_denied=(await b.anonymousDenial()).denied===true;
     const candidates=await Promise.all([b.proof.inspectSystemCandidate("system.version"),b.proof.inspectSystemCandidate("system.info")]);
     const candidate_reads_denied=candidates.every(v=>v.status==="AUTH_REQUIRED");
     const role_candidate_denied=(await b.proof.inspectRoleCandidate()).status==="AUTH_REQUIRED";
     backend=await openRustExecution(b,{initiallyAuthenticated:false});
     const status=await backend.invoke("auth_status");
     const read=await backend.invoke("execute_operation",{operation_id:"user.current",parameters:{}});
     const search=await backend.invoke("search_operations",{page_size:1});
     const unknown=await backend.invoke("execute_operation",{operation_id:"system.info",parameters:{}});
     await backend.close();
     const report={certificate_verified,native_protected_denied,candidate_reads_denied,role_candidate_denied,anonymous_status:status.status==="OK"&&status.authenticated===false,protected_tool_denied:read.status==="AUTH_REQUIRED",catalog_verified:search.status==="OK"&&search.pagination.total===2,unverified_denied:unknown.status==="UNVERIFIED_OPERATION",closed:!backend.active()&&(await backend.invoke("auth_status")).status==="AUTH_REQUIRED"&&(await b.proof.status()).binding_invalid===true};
     report.pass=Object.values(report).every(Boolean);report.credentials_submitted=false;console.log(JSON.stringify(report));if(!report.pass)process.exitCode=1;
   }finally{try{await backend?.close();}finally{await b.dispose();}}
   return;
 }
 if(process.env.ISOC_NATIVE_PREGRANT_FIXTURE==="1"){
   const report=await verifyNativePregrant((onClosed,signal)=>openNativeBinding({origin:"https://remote.isoc.ooo:6002",pin:"sha256//S/tCRfR+wX9Nb97J9qu/TbEC1lcyWws9sH98AzwMQgg=",account:"admin",readOnly:true,onClosed,signal}));
   console.log(JSON.stringify(report));if(!report.pass)process.exitCode=1;return;
 }
 if(process.env.ISOC_RUST_PROOF_FIXTURE==="1"){
   const b=await openNativeBinding({origin:"https://remote.isoc.ooo:6002",pin:"sha256//S/tCRfR+wX9Nb97J9qu/TbEC1lcyWws9sH98AzwMQgg=",account:"admin",readOnly:true});
   try{
     const denial=await b.anonymousDenial();
     const verified=b.stats().verified>0;
     const rust=await verifyRustProofFixture(b);
     const report={rust_native_gateway:rust,native_protected_denied:denial.denied===true,certificate_verified:verified,credentials_submitted:false,pass:rust&&denial.denied===true&&verified};
     console.log(JSON.stringify(report));if(!report.pass)process.exitCode=1;
   }finally{await b.dispose();}
   return;
 }
 const a=generate("a"),b=generate("b");let requests=0,foreignRequests=0;
 foreign=createServer({key:a.key,cert:a.cert},(_req,res)=>{foreignRequests++;res.end("foreign");});
 await new Promise(resolve=>foreign.listen(0,"127.0.0.1",resolve));
 server=createServer({key:a.key,cert:a.cert},(req,res)=>{
   requests++;
   if(req.url==="/redirect"){res.writeHead(302,{Location:"https://127.0.0.1:"+foreign.address().port+"/"});res.end();return;}
   res.writeHead(200,{"Content-Type":"text/plain","Cache-Control":"no-store"});res.end("fixture");
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="https://127.0.0.1:"+server.address().port;
 const good=await probe(origin,a.pin),before=requests;
 const bad=await probe(origin,b.pin);
 const mismatchNoHttp=requests===before;
 const redirect=await probe(origin,a.pin,"/redirect");
 const pass=good.success&&good.matched>0&&before>0&&!bad.success&&bad.denied>0&&mismatchNoHttp&&
   !redirect.success&&foreignRequests===0;
 const allocation_cancellation=await verifyAllocationCancellation(a);
 const report={allocation_cancellation,self_signed_match:good,self_signed_mismatch:bad,wrong_pin_no_http:mismatchNoHttp,
   cross_port_redirect_denied:!redirect.success&&foreignRequests===0,pass:pass&&allocation_cancellation.pass};
 // The two explicitly selected real targets are credential-free, GET/HEAD only.
 // Trusted operator configuration; no generic network probe.
 if(process.env.ISOC_CERT_REAL_TARGETS==="1"){
   const dp="https://remote.isoc.ooo:6002";
   const dpPin="sha256//S/tCRfR+wX9Nb97J9qu/TbEC1lcyWws9sH98AzwMQgg=";
   const publicOrigin="https://dp.isoc.ooo",publicPin=process.env.ISOC_PUBLIC_CERT_PIN;
   if(!publicPin)throw Error("Independently confirmed public certificate pin required");
   report.aio_match=await probe(dp,dpPin,"/auth/is_authenticated");
   report.aio_mismatch=await probe(dp,b.pin,"/auth/is_authenticated");
   report.trusted_match=await probe(publicOrigin,publicPin);
   report.trusted_mismatch=await probe(publicOrigin,b.pin);
   const binding=await openNativeBinding({origin:dp,pin:dpPin,account:"admin",readOnly:true});
   try{
     const auth=await binding.proof.status(),denial=await binding.anonymousDenial();
     report.native_adapter={anonymous:auth.authenticated===false,protected_denied:denial.denied===true,certificate_verified:binding.stats().verified>0};
   }finally{await binding.dispose();}
   report.native_gateway=await verifyGatewayFixture((_id,onClosed)=>openNativeBinding({origin:dp,pin:dpPin,account:"admin",readOnly:true,onClosed}));
   report.pass=report.pass&&Object.values(report.native_gateway).every(Boolean)&&Object.values(report.native_adapter).every(Boolean)&&report.aio_match.success&&report.aio_match.anonymous===true&&
      report.aio_match.matched>0&&!report.aio_mismatch.success&&report.aio_mismatch.denied>0&&
      report.aio_mismatch.httpStatus===null&&report.trusted_match.normalTrust>0&&
      report.trusted_match.matched>0&&report.trusted_match.httpStatus===503&&
      report.trusted_mismatch.normalTrust>0&&!report.trusted_mismatch.success&&
      report.trusted_mismatch.denied>0&&report.trusted_mismatch.httpStatus===null;
 }
 console.log(JSON.stringify(report));
 if(!report.pass)process.exitCode=1;
}catch(e){console.log(JSON.stringify({pass:false,error:e.name}));process.exitCode=1;}
finally{for(const s of [server,foreign])if(s){s.closeAllConnections();await new Promise(r=>s.close(r));}app.exit(process.exitCode||0);}

}
void main();
