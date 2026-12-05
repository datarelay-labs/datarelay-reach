// Bounded OAuth workspaces. Private loopback only.
// Trusted runtime supplies operator consent and a dedicated native binding.
import express from "express";
import {mcpAuthRouter,createOAuthMetadata} from "@modelcontextprotocol/sdk/server/auth/router.js";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
import {openBrowserHttp} from "./browser_http.mjs";
import {bindingReadiness,waitBindingReady} from "./native_login_ready.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";
import {createBrowserConsent} from "./browser_consent.mjs";
export async function openBrowserGateway({resource,createProductMcpServer,redirects=[],clientMetadata={},consentResumeTtlMs=600000,approve,createNativeBinding,prepareNativeBinding=null,createExecutionBackend=null,port=0,maxSessions=1,consentRouter=null,nativeLoginRouter=null,siteConsentRouter=null,browserConsent=false,consentIdentify=null,consentSignInPath=null,consentLoginLink=null,adoptionKey=null,approvedProfileKey=null,onDiagnostic=null,approvalTimeoutMs=60000,validationTimeoutMs=15000,cleanupTimeoutMs=5000,closeDrainMs=20000,readTimeoutMs=30000,browserOperationTimeoutMs,auditCapacity=256,nativeLoginWaitMs=0,nativeLoginPollMs=500,maxSitesPerConnection=3,maxAdditionalSites=maxSessions,siteRequestTtlMs=600000}){
 if(!Number.isSafeInteger(auditCapacity)||auditCapacity<1||auditCapacity>4096||!Number.isSafeInteger(readTimeoutMs)||readTimeoutMs<1||readTimeoutMs>120000||!Number.isSafeInteger(cleanupTimeoutMs)||cleanupTimeoutMs<1||cleanupTimeoutMs>120000||!Number.isSafeInteger(closeDrainMs)||closeDrainMs<1||closeDrainMs>120000||typeof approve!=="function"||(prepareNativeBinding===null?typeof createNativeBinding!=="function":typeof prepareNativeBinding!=="function"||createNativeBinding!==undefined)||(consentRouter!==null&&typeof consentRouter!=="function"))throw Error("Trusted native binding factory required");
 if(nativeLoginRouter!==null&&typeof nativeLoginRouter!=="function")throw Error("Trusted native login router required");
 if((adoptionKey!==null&&typeof adoptionKey!=="function")||(approvedProfileKey!==null&&typeof approvedProfileKey!=="function"))throw Error("Trusted adoption key required");
 if(typeof browserConsent!=="boolean"||(browserConsent&&(consentRouter!==null||prepareNativeBinding===null)))throw Error("Browser consent requires trusted pre-grant controller");
 if(createExecutionBackend!==null&&(typeof createExecutionBackend!=="function"||prepareNativeBinding===null))throw Error("Execution backend requires pre-grant native verification");
 if(!Number.isSafeInteger(nativeLoginWaitMs)||nativeLoginWaitMs<0||nativeLoginWaitMs>approvalTimeoutMs||!Number.isSafeInteger(nativeLoginPollMs)||nativeLoginPollMs<1||nativeLoginPollMs>5000||(nativeLoginWaitMs>0&&prepareNativeBinding===null))throw Error("Invalid trusted login wait configuration");
 if(![maxSitesPerConnection,siteRequestTtlMs].every(n=>Number.isSafeInteger(n)&&n>0)||
    !Number.isSafeInteger(maxAdditionalSites)||maxAdditionalSites<0)throw Error("Invalid workspace capacity");
 let http,closed=false,consent,additionalSites=0;
 const native=new Map();
 const memberOf=new Map();   // connection -> signed-in member (service mode), for revocation by member
 const preparing=new Set(),invalidOwners=new Set(),terminalOwners=new Set();
 // A member's DP native session outlives the OAuth grant that opened it. When a grant ends without a security
 // event the session is kept here, keyed by member, until the member authorizes again (adoption) or the session
 // itself ends (idle limit, DP sign-out, explicit logout, member removal, shutdown).
 const detached=new Map();
 const SOFT_REVOCATIONS=new Set(["refresh_failed","expired","rotation_limit","client_revoke"]);
 // Service-private, bounded metadata only. No tool exposes this buffer.
 const audit=[];
 function record(owner,event){
   audit.push(Object.freeze({connection_id:owner,...event}));
   if(audit.length>auditCapacity)audit.shift();
 }
 const u=new URL(resource),issuer=new URL(u.origin+"/"),metadata=new URL("/.well-known/oauth-protected-resource/mcp",issuer).href;
 function attachWorkspace(entry,member,phase){
   const workspace=createBrowserWorkspace({owner:entry.owner,member,resource,capacity:maxSitesPerConnection,requestTtlMs:siteRequestTtlMs,
     reserve:()=>{if(closed||additionalSites>=maxAdditionalSites)return false;additionalSites++;return true;},
     release:()=>{additionalSites--;}});
   // The existing member admission key captures the approved origin and trust profile.
   let origin=null;
   try{const [,target]=JSON.parse(entry.profileKey);origin=new URL(target).origin;}catch{}
   entry.workspace=workspace;
   entry.primary=workspace.addPrimary(Object.freeze({origin,trust:entry.profileKey}),entry.binding,async b=>{
     // The proof runtime owns native cleanup when it acknowledges disposal.
     let runtimeClean=true;
     if(entry.backend){
       let runtime;
       try{runtime=await entry.backend;}catch(e){runtimeClean=e?.code!=="NATIVE_CLEANUP_INCOMPLETE";}
       if(runtime)try{await runtime.close();return;}catch{runtimeClean=false;}
     }
     await b.dispose();
     if(!runtimeClean)throw Error("Native execution cleanup incomplete");
   },phase);
 }
 function endPrimary(entry){
   if(entry.workspace.qualified())void entry.workspace.closeSite(entry.primary.id);
   else{
     void enrollment.revokeConnection(entry.owner).catch(()=>{});
     void disposeNative(entry.owner).catch(()=>{});
   }
 }
 async function disposeNative(owner){
   const entry=native.get(owner);if(!entry)return;
   {const member=memberOf.get(owner);if(member!==undefined&&detached.get(member)===owner)detached.delete(member);}
   memberOf.delete(owner);entry.detached=false;
   if(!entry.disposal)entry.disposal=entry.workspace.close().then(clean=>{
     if(clean&&native.get(owner)===entry){
       native.delete(owner);
       if(terminalOwners.has(owner))void enrollment.revokeConnection(owner).catch(()=>{});
     }
   });
   return waitCleanup(entry.disposal);
 }
 async function waitCleanup(cleanup){
   let timer;
   try{return await Promise.race([cleanup,new Promise(resolve=>{timer=setTimeout(resolve,cleanupTimeoutMs);})]);}
   finally{clearTimeout(timer);}
 }
 function detach(owner){
   const entry=native.get(owner),member=memberOf.get(owner);
   if(!entry||entry.workspace.qualified()||entry.disposal||closed||typeof member!=="string"||preparing.has(owner)||invalidOwners.has(owner)||terminalOwners.has(owner))return false;
   const previous=detached.get(member);
   entry.detached=true;entry.adopted=false;detached.set(member,owner);
   if(previous!==undefined&&previous!==owner)void disposeNative(previous).catch(()=>{});
   return true;
 }
 async function checkSignedIn(entry){
   const binding=await entry.binding;
   if(await bindingReadiness(binding)!==true)return false;
   // A fresh grant can reuse native sign-in and its open page. References and
   // original artifacts belong to the previous OAuth connection.
   return typeof binding.clearClientState!=="function"||binding.clearClientState()===true;
 }
 // A member who authorizes again takes over the live DP session that their previous connection left. The
 // consent page (member sign-in and approval) still ran; only the DP login is not repeated. A session that is no
 // longer signed in, or was opened for another DP target, is ended instead and the member signs in again.
 async function adopt(member,owner,request){
   if(typeof member!=="string")return false;
   const old=detached.get(member),entry=old===undefined?undefined:native.get(old);
   if(!entry||entry.disposal||entry.detached!==true){detached.delete(member);return false;}
   let key;try{key=adoptionKey===null?null:adoptionKey(member);}catch{key=undefined;}
   if(key===undefined||key!==entry.profileKey){await disposeNative(old);return false;}
   // Taken before any await: no second flight can adopt the same session.
   detached.delete(member);entry.detached=false;entry.adopted=true;
   native.delete(old);memberOf.delete(old);entry.owner=owner;native.set(owner,entry);memberOf.set(owner,member);
   attachWorkspace(entry,member,"verifying");
   preparing.add(owner);
   let signedIn=false;
   try{signedIn=await checkSignedIn(entry);}catch{signedIn=false;}finally{preparing.delete(owner);}
   if(native.get(owner)!==entry||closed)return false;
   if(adoptionKey!==null){
     try{signedIn=signedIn&&adoptionKey(member)===entry.profileKey;}catch{signedIn=false;}
   }
   if(signedIn)entry.primary.phase="ai";
   if(signedIn&&!request.signal.aborted){note("native_adopted");return true;}
   if(signedIn){detach(owner);return false;}
   entry.adopted=false;await disposeNative(owner);
   return false;
 }
 // An attempt that never became a grant must not log out a session that was the member's before it.
 async function abandonNative(owner){
   if(native.get(owner)?.adopted===true&&detach(owner))return;
   return disposeNative(owner);
 }
 const note=reason=>{if(typeof onDiagnostic==="function")try{onDiagnostic({kind:"native_approval",reason});}catch{}};
 async function verifyPrepared(owner,signal=null,waitForLogin=false){
   const entry=native.get(owner);
   if(!entry||entry.disposal||closed)return false;
   if(entry.workspace.qualified())return !entry.detached&&!signal?.aborted;
   try{
     const binding=await entry.binding;
     const current=()=>!closed&&!entry.disposal&&native.get(owner)===entry&&!signal?.aborted;
     if(!current())return false;
     if(waitForLogin&&signal&&nativeLoginWaitMs>0){
       const ready=await waitBindingReady(()=>current()?bindingReadiness(binding):null,{signal,timeoutMs:nativeLoginWaitMs,pollMs:nativeLoginPollMs});
       if(ready&&current()){entry.primary.phase="ai";return true;}
       return false;
     }
     if(entry.primary.phase!=="ai")entry.primary.phase="verifying";
     const ready=await bindingReadiness(binding);
     const ok=current()&&ready===true;
     if(ok){entry.adopted=false;entry.primary.phase="ai";}
     return ok;
   }catch{note("binding_failed");return false;}
 }
 async function approveNative(request){
   if(browserConsent&&!consent?.approved(request)){note("consent_not_approved");return false;}
   // Service mode: the member who signed in on the trusted consent page rides along.
   const context=Object.freeze({member:consent?.member()??null});
   if(prepareNativeBinding&&typeof context.member==="string"&&await adopt(context.member,request.connection_id,request)&&!closed&&!request.signal.aborted)return true;
   if(await approve(request,context)!==true||closed||request.signal.aborted){note(request.signal.aborted?"aborted":"admission_refused");return false;}
   const owner=request.connection_id;
   if(native.has(owner)||native.size>=maxSessions){note("capacity");return false;}
   // The binding reports its own end (idle limit, DP sign-out). entry.owner follows an adoption.
   // Use the approval's captured target identity. Re-reading the current member profile here
   // could label an old binding with a profile saved while the approval reply was pending.
   let profileKey=null;
   if(adoptionKey!==null&&typeof context.member==="string"){
     try{profileKey=approvedProfileKey===null?adoptionKey(context.member):approvedProfileKey(request);}
     catch{profileKey=undefined;}
   }
   const entry={owner,profileKey,binding:Promise.resolve().then(()=>prepareNativeBinding(request,()=>endPrimary(entry)))};
   attachWorkspace(entry,context.member,"human_login");
   native.set(owner,entry);preparing.add(owner);
   if(typeof context.member==="string")memberOf.set(owner,context.member);
   try{
     const verified=await verifyPrepared(owner,request.signal,true);
     if(!(verified&&!request.signal.aborted))note(request.signal.aborted?"aborted":"login_not_verified");
     else note("login_verified");
     return verified&&!request.signal.aborted;
   }finally{preparing.delete(owner);}
 }
 const enrollment=createEnrollmentProvider({resource,allowedRedirects:redirects,clientMetadata,onDiagnostic:typeof onDiagnostic==="function"?onDiagnostic:null,
   approve:prepareNativeBinding?approveNative:approve,maxGrants:maxSessions,approvalTimeoutMs,validationTimeoutMs,
   onAbandon:prepareNativeBinding?abandonNative:async()=>{},
   validateGrant:prepareNativeBinding?verifyPrepared:async()=>true,
   onRevoke:async(id,reason)=>{
     // Only a security event or a native-side end is final for the DP session. Token expiry, a client
     // disconnect or a failed refresh end the grant and its MCP sessions; the DP session stays for the member.
     const keep=prepareNativeBinding!==null&&SOFT_REVOCATIONS.has(reason)&&!invalidOwners.has(id)&&!terminalOwners.has(id);
     const workspaceCleanup=native.get(id)?.workspace.qualified()?disposeNative(id):null;
     try{await http?.revokeOwner(id,{drainResponses:terminalOwners.has(id)});}
     finally{try{if(workspaceCleanup)await workspaceCleanup;else if(!(keep&&detach(id)))await disposeNative(id);}
       finally{invalidOwners.delete(id);terminalOwners.delete(id);}}
   }});
 const app=express();app.disable("x-powered-by");
 const options={provider:enrollment.provider,issuerUrl:issuer,resourceServerUrl:u,scopesSupported:["mcp:tools"]};
 // RFC 9207: stable issuer in metadata and every authorization redirect,
 // including SDK-generated error redirects. Never redirect to an unregistered target.
 const issuerId=u.origin;
 // Match the established document MCP's canonical issuer (no trailing slash).
 app.use((req,res,next)=>{
   if(typeof onDiagnostic==="function"){
     const path=req.path,method=req.method;
     const safePaths=new Set(["/authorize","/register","/token","/revoke","/.well-known/oauth-authorization-server","/.well-known/oauth-protected-resource","/.well-known/oauth-protected-resource/mcp"]);
     if(safePaths.has(path))res.once("finish",()=>{try{onDiagnostic({path,method,status:res.statusCode});}catch{}});
   }
   next();
 });
 app.get(["/.well-known/oauth-protected-resource","/.well-known/oauth-protected-resource/mcp"],(_req,res)=>{
   res.setHeader("Cache-Control","no-store");
   res.json({resource:u.href,authorization_servers:[issuerId],bearer_methods_supported:["header"],scopes_supported:["mcp:tools"]});
 });
 app.get("/.well-known/oauth-authorization-server",(_req,res)=>{
   res.setHeader("Cache-Control","no-store");
   res.json({...createOAuthMetadata(options),issuer:issuerId,token_endpoint_auth_methods_supported:["none"],revocation_endpoint_auth_methods_supported:["none"],
     authorization_response_iss_parameter_supported:true,
     ...(enrollment.clientMetadataSupported?{client_id_metadata_document_supported:true}:{})});
 });
 app.use("/authorize",(_req,res,next)=>{
   const original=res.redirect.bind(res);
   res.redirect=(status,location)=>{
     try{
       if(status!==302||typeof location!=="string")throw Error("Invalid redirect");
       const to=new URL(location),base=new URL(to);
       base.search="";
       if(to.hash||!enrollment.callbackAllowed(base.href)||!(to.searchParams.has("code")!==to.searchParams.has("error")))throw Error("Invalid redirect");
       to.searchParams.set("iss",issuerId);
       return original(302,to.href);
     }catch{return res.status(400).json({error:"invalid_request"});}
   };
   next();
 });
 if(browserConsent){consent=createBrowserConsent({resource,resumeTtlMs:consentResumeTtlMs,knownOrigins:enrollment.httpsOrigins,lookupClient:id=>enrollment.provider.clientsStore.getClient(id),callbackAllowed:enrollment.callbackAllowed,registeredCallbackAllowed:enrollment.registeredCallbackAllowed,identify:consentIdentify,signInPath:consentSignInPath,...(typeof consentLoginLink==="function"&&prepareNativeBinding?{loginLink:consentLoginLink,startAuthorization:(client,params,res)=>enrollment.provider.authorize(client,params,res),issuer:issuerId,flightTtlMs:approvalTimeoutMs+30000}:{}),onDiagnostic:typeof onDiagnostic==="function"?onDiagnostic:null});app.use("/authorize",consent.router);}
 if(siteConsentRouter!==null&&typeof siteConsentRouter!=="function")throw Error("Trusted site consent router required");
 function liveEntry(owner){
   const entry=native.get(owner);
   return !closed&&entry&&!entry.disposal&&!entry.detached&&!preparing.has(owner)&&!invalidOwners.has(owner)&&enrollment.hasGrant(owner)?entry:null;
 }
 function beginSite(details){return liveEntry(details.connection)?.workspace.beginSite(details)??null;}
 if(siteConsentRouter){
   function ticketEntry(member,request){
     for(const [owner,id] of memberOf){
       if(id!==member)continue;
       const entry=liveEntry(owner);
       if(entry?.workspace.hasRequest(member,request))return entry;
     }
     return null;
   }
   app.use("/native-login/site-add",siteConsentRouter({
     start(member){
       const entries=[...memberOf].filter(([,id])=>id===member).map(([owner])=>liveEntry(owner)).filter(Boolean);
       return entries.length===1?entries[0].workspace.requestSite():null;
     },
     has:(member,request)=>ticketEntry(member,request)!==null,
     decline:(member,request)=>ticketEntry(member,request)?.workspace.declineRequest(member,request),
     begin(member,request,profile,prepare){
       const entry=ticketEntry(member,request);
       return entry?beginSite({connection:entry.owner,member,request,profile,prepare}):null;
     }
   }));
   app.use("/native-login/member",(_req,res,next)=>{res.locals.siteConsentEnabled=true;next();});
 }
 if(nativeLoginRouter!==null)app.use("/native-login",nativeLoginRouter);
 if(consentRouter!==null)app.use("/authorize",consentRouter);
 app.use(mcpAuthRouter(options));
 async function acquire(owner){
   if(invalidOwners.has(owner))throw Error("Native connection invalidated");
   // A new MCP transport is NOT a new product session. The authenticated
   // OAuth connection owns the native binding, not the MCP session ID.
   let entry=native.get(owner);
   if(!entry){
     if(prepareNativeBinding)throw Error("Verified native binding missing");
     entry={owner,binding:Promise.resolve().then(()=>createNativeBinding(owner,()=>entry.workspace.qualified()?
       entry.workspace.closeSite(entry.primary.id):enrollment.revokeConnection(owner)))};
     attachWorkspace(entry,null,"ai");
     native.set(owner,entry);
   }
   try{
     const b=await entry.binding;
     if(closed||entry.disposal||preparing.has(owner)||invalidOwners.has(owner))throw Error("Native connection closed");
     // Terminal native state belongs to the OAuth connection, not a
     // transient MCP transport. Keep its tombstone until grant revocation.
     const invalidate=reason=>{
       const owner=entry.owner;
       if(native.get(owner)!==entry)return;
       if(entry.workspace.qualified()){void entry.workspace.closeSite(entry.primary.id);return;}
       if(!invalidOwners.has(owner)){invalidOwners.add(owner);enrollment.invalidateConnection(owner);}
       // Terminal Rust proof starts by disabling grant access, then reports
       // its outcome before the parent closes the execution process.
       if(!["LOGOUT_START","CLEANUP_START"].includes(reason)&&(reason!=="LOGOUT"||createExecutionBackend)){
         terminalOwners.add(owner);
         void disposeNative(owner).catch(()=>{});
       }
     };
     const generic=typeof b.browserControlAvailable==="function";
     // The Rust proof runtime is for bindings that supply native DP witnesses.
     let executionBackend=null;
     if(createExecutionBackend&&!generic&&entry.primary.phase==="ai"){
       try{
         if(!entry.backend)entry.backend=Promise.resolve().then(()=>{if(closed||entry.disposal||invalidOwners.has(owner))throw Error("Native execution closed");return createExecutionBackend(b,{onInvalidated:invalidate});});
         executionBackend=await entry.backend;
         if(typeof executionBackend?.close!=="function"||typeof executionBackend?.active!=="function"||typeof executionBackend?.invoke!=="function")throw Error("Trusted execution backend unavailable");
         if(closed||entry.disposal||invalidOwners.has(owner)||!executionBackend.active())throw Error("Native execution closed");
       }catch(error){
         if(!entry.workspace.qualified()||closed||entry.disposal||invalidOwners.has(owner))throw error;
         void entry.workspace.closeSite(entry.primary.id);
         executionBackend=null;
       }
     }
     return {proof:b.proof,executionBackend,workspace:entry.workspace,primarySite:entry.primary,closeWorkspaceSite:waitCleanup,readArtifact:b.readArtifact??null,browserUi:b.ui??null,policyProfile:b.policyProfile,browserControlAvailable:b.browserControlAvailable,executeNativeOperation:b.executeNativeOperation??null,readTimeoutMs,onInvalidated:invalidate,initiallyAuthenticated:prepareNativeBinding!==null,onAudit:event=>record(owner,event),
       logoutBrowser:generic?()=>{
         if(!entry.browserLogout){
           const owner=entry.owner;
           if(native.get(owner)!==entry||entry.disposal||invalidOwners.has(owner))return false;
           terminalOwners.add(owner);
           invalidate("LOGOUT_START");
           entry.browserLogout=disposeNative(owner).then(()=>{
             // Drain the terminal response even when cleanup could not be confirmed.
             void enrollment.revokeConnection(owner).catch(()=>{});
             return native.get(owner)!==entry;
           });
         }
         return entry.browserLogout;
       }:undefined,
       logoutCurrent:typeof b.logoutCurrent==="function"?async()=>{
         try{return await b.logoutCurrent();}finally{invalidate("DISPOSED");}
       }:undefined,dispose:async()=>{}};
   }catch(e){
     // Remove failed allocation, not a successfully allocated binding that
     // is already being disposed by a concurrent revocation.
     if(!entry.disposal){if(createExecutionBackend){invalidOwners.add(owner);enrollment.invalidateConnection(owner);}await disposeNative(owner).catch(()=>{});}
     throw e;
   }
 }
 try{
   http=await openBrowserHttp({browserOperationTimeoutMs,createProductMcpServer,authorize:async token=>{const owner=await enrollment.authorizeToken(token);return owner&&!invalidOwners.has(owner)?owner:null;},
     createBinding:acquire,maxSessions,port,resourceMetadataUrl:metadata,authRouter:app,onReject:onDiagnostic,
     allowedOrigins:[u.origin,...enrollment.httpsOrigins]});
   // Aggregate counts only, no native identifiers or upstream data.
   function cleanupStatus(){
     const transport=http.cleanupStatus();
     return Object.freeze({transport,native_reservations:native.size,additional_site_reservations:additionalSites,pending_native_preparation:preparing.size,
       complete:transport.complete&&native.size===0&&preparing.size===0});
   }
   return Object.freeze({url:http.url,audit:()=>audit.map(e=>({...e})),cleanupStatus,
   beginSite,
   // Immediately ends every running or pending connection that a member opened: tokens are revoked
   // and the native binding (DP logout, browser, profile) is disposed. Returns how many were ended.
   revokeMember:async member=>{
     if(typeof member!=="string"||!member)return 0;
     const owners=[...memberOf].filter(([,id])=>id===member).map(([owner])=>owner);
     await Promise.allSettled(owners.map(async owner=>{
       try{await enrollment.revokeConnection(owner);}finally{await disposeNative(owner);}
     }));
     return owners.length;
   },
   close:async()=>{
     if(closed)return;closed=true;consent?.close();
     try{await enrollment.close();}finally{
       await http.close();
       await Promise.allSettled([...native.keys()].map(disposeNative));
       // disposeNative() stops waiting after cleanupTimeoutMs while the disposal itself goes on (a binding that was
       // still starting, a slow DP logout). Stopping the service must not report "clean" before it really is.
       const running=[...native.values()].map(entry=>entry.disposal).filter(Boolean);
       if(running.length){let timer;try{await Promise.race([Promise.allSettled(running),new Promise(resolve=>{timer=setTimeout(resolve,closeDrainMs);})]);}finally{clearTimeout(timer);}}
     }
   }});
 }catch(e){consent?.close();await enrollment.close();await http?.close();throw e;}
}
