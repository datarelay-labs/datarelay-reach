// Trusted Electron main-process native browser adapter. No generic eval or
// credential inputs. Currently used only by credential-free runtime fixtures.
import {BrowserWindow} from "electron";
import {newMemorySession,isMemorySession,clearMemorySession} from "./memory_session.mjs";
import {createVerifier} from "./verifier.mjs";
import {createReadProof,browserRead,buildDigest} from "../browser/read_catalog.mjs";
import {browserChart} from "../browser/native_chart_proof.mjs";
import {browserRoleRead,rolePlan} from "../browser/tenant_role_proof.mjs";
import {requestCurrentSessionLogout,browserLogout} from "../browser/native_logout.mjs";
import {verifyNativeLogout} from "../browser/logout_proof.mjs";
import {bindNativeIdentity} from "../mcp/bound_identity.mjs";
import {settings} from "../browser/target_settings.mjs";
import {createNativeLifecycle} from "./native_lifecycle.mjs";

export async function openNativeBinding({origin,pin,account,readOnly=false,visible=false,roleAcceptance=false,chartAcceptance=false,onClosed=()=>{}}){
 const cfg=settings(origin,pin);
 if(!cfg.pin||typeof account!=="string"||!account||account.length>256||/[\s/\x00-\x1f\x7f]/u.test(account)||
   typeof readOnly!=="boolean"||typeof visible!=="boolean"||typeof roleAcceptance!=="boolean"||typeof chartAcceptance!=="boolean"||typeof onClosed!=="function")throw Error("Trusted fixed target/account/pin required");
 origin=cfg.origin;
 if(roleAcceptance&&(origin!=="https://remote.isoc.ooo:6002"||!rolePlan.some(r=>r.name===account)))throw Error("Designated lab role acceptance only");
 if(chartAcceptance&&(!roleAcceptance||readOnly||!["admin","mcp-reader"].includes(account)))throw Error("Explicit designated chart acceptance required");
 const policy=createVerifier(origin,pin);
 const ses=newMemorySession();
 let closed=false,logoutResult,w,raw;
 const counts={verified:0,denied:0,blocked:0};
 const lifecycle=createNativeLifecycle({onClosed,cleanup:async()=>{
   try{await logoutOnce();}finally{
     closed=true;
     // Attempt all cleanup steps even if one fails; do not attest disposal
     // unless every step completed.
     let failed=false;
     for(const step of [()=>{if(w&&!w.isDestroyed())w.destroy();},()=>clearMemorySession(ses)]){
       try{await step();}catch{failed=true;}
     }
     if(failed)throw Error("Native cleanup incomplete");
   }
 }});
 function dispose(){return lifecycle.dispose();}
 function logoutOnce(){
   if(!logoutResult)logoutResult=(async()=>{
     if(closed||readOnly||!raw)return {native_logout_verified:false,post_logout_read_denied:false};
     const unknown={native_logout_verified:false,post_logout_read_denied:false};let timer;
     try{return await Promise.race([(async()=>{
       await requestCurrentSessionLogout(page,origin,raw);
       return await verifyNativeLogout(raw,{attempts:1});
     })(),new Promise(resolve=>{timer=setTimeout(()=>resolve(unknown),60000);})]);}
     catch{return unknown;}finally{clearTimeout(timer);}
   })();
   return logoutResult;
 }
 const page={
   url:()=>w&&!w.isDestroyed()?w.webContents.getURL():"",
   evaluate:async(fn,args)=>{
     if(closed||!w||w.isDestroyed()||new URL(page.url()).origin!==origin||
       ![browserRead,browserLogout,...(roleAcceptance?[browserRoleRead]:[]),...(chartAcceptance?[browserChart]:[])].includes(fn)||(readOnly&&fn===browserLogout))throw Error("Fixed native evaluator required");
     // Only repository-owned functions and JSON arguments; never model code.
     const code="("+fn.toString()+")("+JSON.stringify(args)+")";
     return w.webContents.executeJavaScriptInIsolatedWorld(1001,[{code}]);
   }
 };
 try{
 ses.setCertificateVerifyProc((r,cb)=>{
   const decision=policy.decision(r);
   if(decision===-2)counts.denied++;else counts.verified++;
   cb(decision);
 });
 ses.webRequest.onBeforeRequest((d,cb)=>{
   const permitted=policy.allows(d.url)&&(!readOnly||["GET","HEAD"].includes(d.method));
   if(!permitted)counts.blocked++;
   cb({cancel:!permitted});
 });
 ses.setPermissionRequestHandler((_wc,_permission,cb)=>cb(false));
 ses.setPermissionCheckHandler(()=>false);
 ses.on("will-download",e=>e.preventDefault());
 await ses.setProxy({mode:"direct"});
   w=new BrowserWindow({show:false,width:1280,height:850,title:"Stellar Cyber native login",
     webPreferences:{session:ses,sandbox:true,contextIsolation:true,nodeIntegration:false,nodeIntegrationInSubFrames:false,webSecurity:true,devTools:false,webviewTag:false}});
   w.webContents.setWindowOpenHandler(()=>({action:"deny"}));
   w.webContents.on("will-navigate",(e,url)=>{if(!policy.allows(url))e.preventDefault();});
   w.webContents.on("will-redirect",(e,url)=>{if(!policy.allows(url))e.preventDefault();});
   w.webContents.on("will-attach-webview",e=>e.preventDefault());
   w.on("close",e=>{if(!closed){e.preventDefault();void lifecycle.nativeClosed().catch(()=>{});}});
   w.webContents.on("render-process-gone",()=>{void lifecycle.nativeClosed().catch(()=>{});});
   await w.loadURL(origin+"/");
   raw=createReadProof(page,origin);
   // Anonymous initial state must be proven before any operator login.
   let initial;
   for(let i=0;i<3;i++){
     try{initial=await raw.status();break;}catch{if(i<2)await new Promise(r=>setTimeout(r,500));}
   }
   if(lifecycle.closing()||initial?.authenticated!==false||counts.verified<1)throw Error("Native anonymous preflight not verified");
   if(visible)w.show();
   const candidate=roleAcceptance?{...raw,inspectRole:(role,binding,targets)=>{
     if(role!==account)throw Error("Role mismatch");
     return page.evaluate(browserRoleRead,{origin,digest:buildDigest,role,binding,targets});
   },...(chartAcceptance?{inspectChart:(role,binding,action,custId,target,baseline)=>{
     if(role!==account)throw Error("Role mismatch");
     return page.evaluate(browserChart,{origin,digest:buildDigest,role,binding,action,custId,target,baseline});
   }}:{})}:raw;
   return Object.freeze({proof:lifecycle.wrapProof(bindNativeIdentity(candidate,account)),logoutCurrent:logoutOnce,dispose,
     anonymousDenial:()=>raw.verifyLoggedOutDenial(),stats:()=>({...counts,memory_only:isMemorySession(ses)})});
 }catch(e){try{await dispose();}catch{const failure=Error("Native allocation cleanup incomplete");failure.code="NATIVE_CLEANUP_INCOMPLETE";throw failure;}throw e;}
}
