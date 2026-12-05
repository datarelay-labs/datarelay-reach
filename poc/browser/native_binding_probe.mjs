// Credential-free UB11 exact-candidate probe through the real universal binding
// (tunnel, Native Login Viewer page, native diagnostics). Never submits credentials.
// Usage: node native_binding_probe.mjs <origin> <pin> [runs] [timeoutMs]
import {pathToFileURL} from "node:url";
import {classifyRun,summarizeRuns,upstreamEvidence} from "./native_transport_probe.mjs";

async function once(openPlaywrightBinding,origin,pin,run,timeout){
 const out={mode:"binding",run,requests:0,protocols:{},connections:0,input_ms:null,upstream:[],diagnostics:{}};
 let binding,viewer;
 const t0=performance.now();
 try{
  binding=await openPlaywrightBinding({origin,pin,generic:true,policyProfile:"universal",
   ...(process.env.ISOC_PROBE_CA==="1"?{nativeCertificateException:false}:{}),
   loginTtlMs:timeout+10000,sessionTtlMs:60000,
   onDiagnostic:event=>{const key=[event?.kind,event?.phase,event?.reason].filter(Boolean).join("/")||"other";out.diagnostics[key]=(out.diagnostics[key]??0)+1;},
   attachHuman:async input=>{
    viewer=input;
    const context=input.page.context();
    context.on("request",()=>{out.requests++;});
    context.on("response",response=>{
     if(response.status()>=500)out.upstream.push(upstreamEvidence(response.status(),response.url(),response.headers()));
    });
    return {revoke:async()=>true,close:async()=>{}};
   }});
  if(!viewer)throw Error("viewer unavailable");
  const input=viewer.page.locator('input:visible:is(:not([type]),[type="text"],[type="email"],[type="password"])').first();
  try{
   await input.waitFor({state:"visible",timeout});
   out.input_ms=Math.round(performance.now()-t0);
  }catch{out.input_ms=null;}
 }catch(error){out.error=String(error?.message??error).slice(0,120);}
 finally{try{await binding?.dispose();}catch{}}
 out.result=classifyRun(out);
 console.log(JSON.stringify(out));
 return out;
}

async function main(){
 const [, , origin,pin,runsArg="5",timeoutArg="45000"]=process.argv;
 if(!origin||!pin){console.error("Usage: node native_binding_probe.mjs <origin> <pin> [runs] [timeoutMs]");process.exit(2);}
 const {openPlaywrightBinding}=await import("./playwright_binding.mjs");
 const runs=[];
 for(let i=1;i<=Number(runsArg);i++)runs.push(await once(openPlaywrightBinding,origin,pin,i,Number(timeoutArg)));
 console.log(JSON.stringify({summary:summarizeRuns(runs)}));
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
