import {desktopLoginPath} from "./desktop_login.mjs";
// Bounded OAuth workspaces. Private loopback only.
// Trusted runtime supplies operator consent and a dedicated native binding.
import {TemporarilyUnavailableError} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import express from "express";
import {randomUUID} from "node:crypto";
import {mcpAuthRouter,createOAuthMetadata} from "@modelcontextprotocol/sdk/server/auth/router.js";
import {createTokenRateGuard} from "./token_rate_guard.mjs";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
import {openBrowserHttp} from "./browser_http.mjs";
import {bindingReadiness,waitBindingReady} from "./native_login_ready.mjs";
import {createBrowserWorkspace,forgetParkedSites,memberConnectionProfile} from "./browser_workspace.mjs";
import {createBrowserConsent} from "./browser_consent.mjs";
export async function openBrowserGateway({resource,createProductMcpServer,redirects=[],clientMetadata={},consentResumeTtlMs=600000,approve,createNativeBinding,prepareNativeBinding=null,createExecutionBackend=null,port=0,maxSessions=1,maxConnectionsPerMember=3,consentRouter=null,nativeLoginRouter=null,siteConsentRouter=null,desktopLoginRouter=null,desktopForMember=null,registry=null,sessionPersistence=null,prepareRegistered=null,preparePublic=null,revokeSessionState=member=>sessionPersistence?.store.removeMember(member),attachWorkingSites=null,browserConsent=false,consentIdentify=null,consentSignInPath=null,consentLoginLink=null,adoptionKey=null,approvedProfileKey=null,matchSiteProfile=null,enrollmentClock=Date.now,onDiagnostic=null,approvalTimeoutMs=60000,validationTimeoutMs=15000,cleanupTimeoutMs=5000,closeDrainMs=20000,readTimeoutMs=30000,browserOperationTimeoutMs,auditCapacity=256,nativeLoginWaitMs=0,nativeLoginPollMs=500,maxSitesPerConnection=3,maxActiveSitesPerConnection=maxSitesPerConnection,maxActiveSitesPerService=20,maxAdditionalSites=maxSessions*(maxActiveSitesPerConnection-1),siteRequestTtlMs=600000,grantStore=null,memberFingerprint=null}){
 if(!Number.isSafeInteger(maxConnectionsPerMember)||maxConnectionsPerMember<1||maxConnectionsPerMember>20)throw Error("Invalid member connection capacity");
 if(!Number.isSafeInteger(auditCapacity)||auditCapacity<1||auditCapacity>4096||!Number.isSafeInteger(readTimeoutMs)||readTimeoutMs<1||readTimeoutMs>120000||!Number.isSafeInteger(cleanupTimeoutMs)||cleanupTimeoutMs<1||cleanupTimeoutMs>120000||!Number.isSafeInteger(closeDrainMs)||closeDrainMs<1||closeDrainMs>120000||typeof approve!=="function"||(prepareNativeBinding===null?typeof createNativeBinding!=="function":typeof prepareNativeBinding!=="function"||createNativeBinding!==undefined)||(consentRouter!==null&&typeof consentRouter!=="function"))throw Error("Trusted native binding factory required");
 if(nativeLoginRouter!==null&&typeof nativeLoginRouter!=="function")throw Error("Trusted native login router required");
 if(grantStore!==null&&(prepareNativeBinding===null||preparePublic===null||typeof memberFingerprint!=="function"))throw Error("Grant persistence requires member-only native admission and a member fingerprint");
 if((adoptionKey!==null&&typeof adoptionKey!=="function")||(approvedProfileKey!==null&&typeof approvedProfileKey!=="function"))throw Error("Trusted adoption key required");
 if(typeof browserConsent!=="boolean"||(browserConsent&&(consentRouter!==null||prepareNativeBinding===null)))throw Error("Browser consent requires trusted pre-grant controller");
 if(createExecutionBackend!==null&&(typeof createExecutionBackend!=="function"||prepareNativeBinding===null))throw Error("Execution backend requires pre-grant native verification");
 if(!Number.isSafeInteger(nativeLoginWaitMs)||nativeLoginWaitMs<0||nativeLoginWaitMs>approvalTimeoutMs||!Number.isSafeInteger(nativeLoginPollMs)||nativeLoginPollMs<1||nativeLoginPollMs>5000||(nativeLoginWaitMs>0&&prepareNativeBinding===null))throw Error("Invalid trusted login wait configuration");
 if(matchSiteProfile!==null&&typeof matchSiteProfile!=="function")throw Error("Trusted site profile matcher required");
 if(![maxActiveSitesPerConnection,maxActiveSitesPerService,siteRequestTtlMs].every(n=>Number.isSafeInteger(n)&&n>0)||
    !Number.isSafeInteger(maxAdditionalSites)||maxAdditionalSites<0)throw Error("Invalid workspace capacity");
 let http,closed=false,consent,additionalSites=0;
 const siteCapacity={limit:maxActiveSitesPerService,usage:0};
 const native=new Map(),siteOwners=new Map(),revokingMembers=new Map(),purgingMembers=new Map();
 const memberOf=new Map();   // connection -> signed-in member (service mode), for revocation by member
 const memberApprovals=new Map(),preparing=new Set(),invalidOwners=new Set(),terminalOwners=new Set();
 // Soft grant loss retains a workspace for the same member and OAuth client redirect.
 const detached=new Map();
 const replacementKey=(member,request)=>JSON.stringify([member,request.client_id,request.redirect_uri]);
 const SOFT_REVOCATIONS=new Set(["refresh_failed","expired","replaced"]);
 // Service-private, bounded metadata only. No tool exposes this buffer.
 const audit=[];
 function record(owner,event){
   audit.push(Object.freeze({connection_id:owner,...event}));
   if(audit.length>auditCapacity)audit.shift();
   if(event.status==="OBSERVATION_FAILED"&&event.reason==="projection_failed")
     try{onDiagnostic?.({kind:"browser_observation",reason:event.reason});}catch{}
 }
 const u=new URL(resource),issuer=new URL(u.origin+"/"),metadata=new URL("/.well-known/oauth-protected-resource/mcp",issuer).href;
 function attachWorkspace(entry,member,phase){
   const workspace=createBrowserWorkspace({owner:entry.owner,member,resource,capacity:maxActiveSitesPerConnection,registry:typeof member==="string"?registry:null,requestTtlMs:siteRequestTtlMs,waitCleanup,sessionPersistence,onDiagnostic:sessionPersistence?.onDiagnostic??onDiagnostic,siteOwners,linkScope:registry&&siteConsentRouter?randomUUID():null,siteCapacity:registry&&typeof member==="string"?siteCapacity:null,prepareRegistered,preparePublic,
     isRevoking:()=>revokingMembers.has(member)||purgingMembers.has(member),
     siteLifecycle:!!siteConsentRouter&&typeof member==="string",
     onNoReady:()=>{if(entry.detached)void disposeNative(entry.owner);},
     reserve:()=>{if(closed||additionalSites>=maxAdditionalSites)return false;additionalSites++;return true;},
     release:()=>{additionalSites--;}});
   // The existing member admission key captures the approved origin and trust profile.
   let origin=null,profile={};
   try{
     const [generic,target,pin,account,site_id,connectAddress,source]=JSON.parse(entry.profileKey);
     origin=new URL(target).origin;
     if(registry&&site_id)profile={generic,pin,account:account??undefined,site_id,connectAddress,source};
   }catch{}
   entry.workspace=workspace;
   if(entry.connectionOnly)return;
   entry.primary=workspace.addPrimary(Object.freeze({origin,trust:entry.profileKey,...profile}),entry.binding,async b=>{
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
 // Waiting for the binding must end with the approval: an attempt that was given up cannot hold the member's approval lock.
 function bindingOrAbort(entry,signal){
   if(!signal)return entry.binding;
   return new Promise((resolve,reject)=>{
     const onAbort=()=>reject(Error("aborted"));
     // The binding's own outcome is always observed, so a rejection after an abort is never unhandled.
     entry.binding.then(value=>{signal.removeEventListener("abort",onAbort);resolve(value);},error=>{signal.removeEventListener("abort",onAbort);reject(error);});
     if(signal.aborted){reject(Error("aborted"));return;}
     signal.addEventListener("abort",onAbort,{once:true});
   });
 }
 function siteLifecycle(entry){return entry.workspace.siteLifecycle||entry.workspace.qualified();}
 function endPrimary(entry,reason){
   if(siteLifecycle(entry))void entry.workspace.nativeEnded(entry.primary,reason);
   else{
     void enrollment.revokeConnection(entry.owner).catch(()=>{});
     void disposeNative(entry.owner).catch(()=>{});
   }
 }
 async function disposeNative(owner,reason=closed?"shutdown":"disconnected"){
   const entry=native.get(owner);if(!entry)return;
   if(detached.get(entry.replacementKey)===owner)detached.delete(entry.replacementKey);
   memberOf.delete(owner);entry.detached=false;
   if(!entry.disposal)entry.disposal=entry.workspace.close(reason).then(async clean=>{
     if(clean&&entry.connectionOnly){
       // A binding that never settles must not keep the slot: the entry is released after the cleanup bound and the lease is
       // disposed whenever the binding does settle.
       let timer;
       const outcome=await Promise.race([entry.binding.then(lease=>({lease}),()=>({lease:null})),
         new Promise(resolve=>{timer=setTimeout(()=>resolve(null),cleanupTimeoutMs);})]);
       clearTimeout(timer);
       if(outcome===null)void entry.binding.then(lease=>lease?.dispose(),()=>{}).catch(()=>{});
       else await outcome.lease?.dispose();
     }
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
   if(!entry||entry.disposal||closed||typeof member!=="string"||preparing.has(owner)||invalidOwners.has(owner)||terminalOwners.has(owner))return false;
   if(!entry.workspace.hasReadySite()||!entry.workspace.suspend())return false;
   const previous=detached.get(entry.replacementKey);
   entry.detached=true;entry.adopted=false;detached.set(entry.replacementKey,owner);
   if(previous!==undefined&&previous!==owner)void disposeNative(previous).catch(()=>{});
   return true;
 }
 // Claim a detached workspace before any asynchronous profile checks.
 async function adopt(member,owner,request,replacedOwner){
   const key=replacementKey(member,request);
   const old=detached.get(key),entry=old===undefined?undefined:native.get(old);
   if(!entry||entry.disposal||!entry.detached)return false;
   // A client registration may back several concurrent grants. An explicit replacement identifies its predecessor.
   if(replacedOwner!==undefined?old!==replacedOwner:[...native.values()].some(peer=>
     peer!==entry&&peer.replacementKey===key&&!peer.detached&&!peer.disposal))return false;
   detached.delete(key);entry.detached=false;entry.adopted=true;
   native.delete(old);memberOf.delete(old);entry.owner=owner;native.set(owner,entry);memberOf.set(owner,member);
   preparing.add(owner);
   let adopted=false;
   try{
     await entry.detachDrain;
     const primaryMatches=()=>{
       const profileKey=adoptionKey===null?null:adoptionKey(member);
       return profileKey!==undefined&&profileKey===entry.profileKey;
     };
     adopted=await entry.workspace.adopt({owner,member,waitCleanup,stillMatches:site=>site.profile?.site_id?
       !registry.changing(member,site.id)&&registry.select(member,site.id).site?.origin===site.profile.origin:site!==entry.primary||primaryMatches(),matches:site=>{
       if(native.get(owner)!==entry||closed)return false;
       if(site===entry.primary&&!site.profile?.site_id)return primaryMatches();
       return matchSiteProfile?.(member,site.profile)??false;
     }});
   }finally{preparing.delete(owner);}
   if(native.get(owner)!==entry||entry.disposal||closed)return false;
   if(adopted&&!request.signal.aborted){note("native_adopted");return true;}
   if(adopted&&detach(owner))return false;
   entry.adopted=false;await disposeNative(owner);
   return false;
 }
 // An attempt that never became a grant must not log out a session that was the member's before it.
 async function abandonNative(owner){
   if(native.get(owner)?.adopted===true&&(preparing.has(owner)||detach(owner)))return;
   return disposeNative(owner);
 }
// Stored grants that are being brought back after a restart, with their stored note: until each one has its native entry
 // it still belongs in the stored file, so another grant failing first cannot drop it.
 const restoring=new Map(),pinned=new Map();
 const note=reason=>{if(typeof onDiagnostic==="function")try{onDiagnostic({kind:"native_approval",reason});}catch{}};
 async function verifyPrepared(owner,signal=null,waitForLogin=false){
   const entry=native.get(owner);
   if(!entry||entry.disposal||closed)return false;
   if(entry.connectionOnly){
     try{return !!await bindingOrAbort(entry,signal)&&!entry.detached&&!entry.disposal&&!closed&&!signal?.aborted;}
     catch{return false;}
   }
   if(siteLifecycle(entry)&&(entry.adopted||enrollment.hasGrant(owner))){
     return !entry.detached&&!signal?.aborted&&(enrollment.hasGrant(owner)||entry.workspace.hasReadySite());
   }
   try{
     const binding=await bindingOrAbort(entry,signal);
     const current=()=>!closed&&!entry.disposal&&native.get(owner)===entry&&!signal?.aborted&&
       !["closing","closed"].includes(entry.primary.phase);
     if(!current())return false;
     if(waitForLogin&&signal&&nativeLoginWaitMs>0){
       const ready=await waitBindingReady(()=>current()?bindingReadiness(binding):null,{signal,timeoutMs:nativeLoginWaitMs,pollMs:nativeLoginPollMs});
       if(ready&&current()){if(entry.primary.phase!=="ai")await entry.workspace.markReady(entry.primary);return current();}
       return false;
     }
     if(entry.primary.phase!=="ai")entry.primary.phase="verifying";
     const ready=await bindingReadiness(binding);
     const ok=current()&&ready===true;
     if(ok){entry.adopted=false;if(entry.primary.phase!=="ai")await entry.workspace.markReady(entry.primary);}
     return ok;
   }catch{if(!signal?.aborted)note("binding_failed");return false;}
 }
 async function approveNative(request){
   if(browserConsent&&!consent?.approved(request)){note("consent_not_approved");return false;}
   // Service mode: the member who signed in on the trusted consent page rides along.
   const member=consent?.member()??null;
   if(typeof member!=="string")return prepareApproved(request,Object.freeze({member}));
   if(memberApprovals.has(member)||revokingMembers.has(member)||purgingMembers.has(member))return false;
   const approval=new AbortController();
   const current=()=>!closed&&!request.signal.aborted&&!approval.signal.aborted;
   memberApprovals.set(member,approval);
   try{
     const own=[...memberOf].filter(([owner,id])=>{
       const entry=native.get(owner);
       return id===member&&!entry.detached&&!entry.disposal;
     }).map(([owner])=>owner);
     let replacedOwner;
     if(own.length>=maxConnectionsPerMember){
       // Code exchanges already in progress still occupy a slot but cannot be replaced.
       const oldest=own.filter(enrollment.hasGrant)
         .sort((a,b)=>enrollment.grantUsage(a)-enrollment.grantUsage(b))[0];
       if(!oldest)return false;
       replacedOwner=oldest;
       await enrollment.revokeConnection(oldest,"replaced");
       const replaced=native.get(oldest);
       if(replaced?.detached&&replaced.replacementKey!==replacementKey(member,request))await disposeNative(oldest);
     }
     if(!current())return false;
     if(await adopt(member,request.connection_id,request,replacedOwner))return current();
     if(!current())return false;
     return await prepareApproved(request,Object.freeze({member,current}));
   }finally{memberApprovals.delete(member);}
 }
 async function prepareApproved(request,context){
   // A signed-in member at capacity gets a temporary refusal, as when grants counted against capacity at authorization.
   if(typeof context.member==="string"&&!native.has(request.connection_id)&&native.size>=maxSessions){
     note("capacity");throw new TemporarilyUnavailableError("Native capacity reached");
   }
   if(await approve(request,context)!==true||closed||request.signal.aborted||context.current?.()===false){note(request.signal.aborted?"aborted":"admission_refused");return false;}
   const owner=request.connection_id;
   if(native.has(owner)||native.size>=maxSessions){note("capacity");return false;}
   // The binding reports its own end (idle limit, DP sign-out). entry.owner follows an adoption.
   // Use the approval's captured target identity. Re-reading the current member profile here
   // could label an old binding with a profile saved while the approval reply was pending.
   let profileKey=null;
   if((approvedProfileKey!==null||adoptionKey!==null)&&typeof context.member==="string"){
     try{profileKey=approvedProfileKey===null?adoptionKey(context.member):approvedProfileKey(request);}
     catch{profileKey=undefined;}
   }
   const connectionOnly=preparePublic!==null&&profileKey===memberConnectionProfile;
   // A grant brought back after a restart is only valid without a browser sign-in; never start one on its behalf.
   if(context.rehydrate===true&&!connectionOnly){context.abort?.();note("rehydrate_refused");return false;}
   const entry={owner,profileKey,connectionOnly,replacementKey:replacementKey(context.member,request),binding:Promise.resolve().then(async()=>prepareNativeBinding(request,reason=>endPrimary(entry,reason),
     connectionOnly?undefined:await entry.workspace.primaryOptions(entry.primary)))};
   attachWorkspace(entry,context.member,"human_login");
   native.set(owner,entry);preparing.add(owner);
   if(typeof context.member==="string")memberOf.set(owner,context.member);
   try{
     const verified=await verifyPrepared(owner,request.signal,true);
     if(!(verified&&!request.signal.aborted))note(request.signal.aborted?"aborted":"login_not_verified");
     else note(context.rehydrate===true?"rehydrated":"login_verified");
     return verified&&!request.signal.aborted;
   }finally{preparing.delete(owner);}
 }
 const enrollment=createEnrollmentProvider({resource,allowedRedirects:redirects,clientMetadata,clock:enrollmentClock,allowReplacement:!!siteConsentRouter||adoptionKey!==null,onDiagnostic:typeof onDiagnostic==="function"?onDiagnostic:null,
   approve:prepareNativeBinding?approveNative:approve,maxGrants:maxSessions,approvalTimeoutMs,validationTimeoutMs,
   onAbandon:prepareNativeBinding?abandonNative:async()=>{},
   validateGrant:prepareNativeBinding?verifyPrepared:async()=>true,
   // Only grants that need no browser sign-in of their own (member-only entries) can be kept across a restart, and each is
   // stored with the member it belongs to and a fingerprint of that member's invitation, so a removed member or a changed
   // invitation still ends it when the service comes back.
   ...(grantStore===null?{}:{store:grantStore,
     persistGrant:id=>{if(restoring.has(id))return true;const entry=native.get(id);return entry?.connectionOnly===true&&!entry.detached&&!entry.disposal&&typeof memberOf.get(id)==="string";},
     grantExtra:id=>{if(restoring.has(id))return restoring.get(id);if(pinned.has(id))return pinned.get(id);const member=memberOf.get(id);const print=typeof member==="string"?memberFingerprint(member):null;return typeof print==="string"?JSON.stringify({m:member,f:print}):false;}}),
   onRevoke:async(id,reason)=>{
     const entry=native.get(id);
     const keep=prepareNativeBinding!==null&&SOFT_REVOCATIONS.has(reason)&&!invalidOwners.has(id)&&!terminalOwners.has(id)&&detach(id);
     const revokeState=!closed&&!SOFT_REVOCATIONS.has(reason);
     const member=memberOf.get(id);
     const cleanup=keep?null:(async()=>{
       const purge=revokeState&&member&&!terminalOwners.has(id)&&!revokingMembers.has(member);
       if(purge)purgingMembers.set(member,(purgingMembers.get(member)??0)+1);
       try{
         await Promise.all([disposeNative(id,revokeState?"closed_revoked":undefined),purge?closeRegisteredClaims(member):null]);
         if(purge&&sessionPersistence)await revokeSessionState(member);
       }finally{
         if(purge){
           const remaining=purgingMembers.get(member)-1;
           if(remaining)purgingMembers.set(member,remaining);
           else purgingMembers.delete(member);
         }
       }
     })();
     const drain=http?.revokeOwner(id,{drainResponses:terminalOwners.has(id)});
     if(keep)entry.detachDrain=Promise.resolve(drain).catch(()=>{});
     try{await drain;}
     finally{try{await cleanup;}finally{invalidOwners.delete(id);terminalOwners.delete(id);}}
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
     const arrived=performance.now();
     if(safePaths.has(path))res.once("finish",()=>{try{onDiagnostic({path,method,status:res.statusCode,ms:Math.round(performance.now()-arrived)});}catch{}});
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
 async function revokeMember(member){
   if(typeof member!=="string"||!member)return 0;
   if(revokingMembers.has(member))return revokingMembers.get(member);
   memberApprovals.get(member)?.abort();
   const owners=[...memberOf].filter(([,id])=>id===member).map(([owner])=>owner);
   const cleanup=Promise.resolve().then(async()=>{
     await Promise.allSettled(owners.map(async owner=>{
       try{await enrollment.revokeConnection(owner);}
       finally{await disposeNative(owner,"closed_revoked");}
     }));
     if(sessionPersistence)await revokeSessionState(member);
     forgetParkedSites(siteOwners,member);
     return owners.length;
   });
   revokingMembers.set(member,cleanup);
   try{return await cleanup;}
   finally{revokingMembers.delete(member);}
 }
 function closeRegisteredClaims(member,id){
   const claims=[...siteOwners.values()].filter(claim=>claim.member===member&&(id===undefined||claim.id===id));
   return waitCleanup(Promise.all(claims.map(claim=>claim.close("closed_revoked"))).then(results=>results.every(Boolean)));
 }
 function beginSite(details){return liveEntry(details.connection)?.workspace.beginSite(details)??null;}
 if(siteConsentRouter){
   // Assistant links identify their workspace. Legacy console links resolve within the signed-in member.
   const siteEntry=(member,id,scope)=>{
     let first=null,working=null;
     for(const [owner,identity] of memberOf){
       if(identity!==member)continue;
       const entry=liveEntry(owner);
       if(!entry)continue;
       if(scope!==undefined){
         if(entry.workspace.registered?.linkScope===scope)return entry;
         continue;
       }
       first??=entry;
       const held=entry.workspace.registered?.status(id);
       if(held?.login_url)return entry;
       if(held?.active)working??=entry;
     }
     return working??first;
   };
   attachWorkingSites?.({
     revokeMember,
     status:(member,id)=>siteEntry(member,id)?.workspace.registered?.status(id),
     activate:(member,id,reason)=>siteEntry(member,id)?.workspace.registered?.activate(id,reason),
     close:(member,id)=>{
       const entry=siteEntry(member,id);
       return entry?.workspace.registered?waitCleanup(entry.workspace.registered.close(id)):closeRegisteredClaims(member,id);
     }
   });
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
     activate:(member,id,scope,options)=>siteEntry(member,id,scope)?.workspace.registered?.activate(id,undefined,options),
     ticket:(member,request)=>ticketEntry(member,request)?.workspace.registered?.ticket(member,request),
     has:(member,request)=>ticketEntry(member,request)!==null,
     decline:(member,request)=>ticketEntry(member,request)?.workspace.declineRequest(member,request),
     begin(member,request,profile,prepare){
       const entry=ticketEntry(member,request);
       return entry?beginSite({connection:entry.owner,member,request,profile,prepare}):null;
     }
   }));
   app.use("/native-login/member",(_req,res,next)=>{res.locals.siteConsentEnabled=true;next();});
 }
 if(desktopLoginRouter!==null)app.use(desktopLoginPath,desktopLoginRouter);
 if(nativeLoginRouter!==null)app.use("/native-login",nativeLoginRouter);
 if(consentRouter!==null)app.use("/authorize",consentRouter);
 // The SDK's own token limit is one 50-per-15-minute bucket per remote address, and behind the proxy that address is the
// proxy for every user. token_rate_guard.mjs charges each connection, client and unauthenticated request separately.
 app.use("/token",createTokenRateGuard({connectionOf:enrollment.connectionOfRefresh,
   onDiagnostic:typeof onDiagnostic==="function"?onDiagnostic:undefined}));
 app.use(mcpAuthRouter({...options,tokenOptions:{rateLimit:false}}));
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
     if(closed||entry.disposal||entry.detached||native.get(owner)!==entry||preparing.has(owner)||invalidOwners.has(owner))throw Error("Native connection closed");
     // Terminal native state belongs to the OAuth connection, not a
     // transient MCP transport. Keep its tombstone until grant revocation.
     const invalidate=reason=>{
       if(entry.connectionOnly)return;
       const owner=entry.owner;
       if(native.get(owner)!==entry)return;
       if(siteLifecycle(entry)){
         if(reason==="LOGOUT_START"&&sessionPersistence){void entry.workspace.discardBindingState(entry.primary);return;}
         void entry.workspace.closeBinding(entry.primary,reason==="LOGOUT"?"closed_logout":"closed_error");
         return;
       }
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
     if(createExecutionBackend&&!generic&&entry.primary?.phase==="ai"){
       try{
         if(!entry.backend)entry.backend=Promise.resolve().then(()=>{if(closed||entry.disposal||invalidOwners.has(owner))throw Error("Native execution closed");return createExecutionBackend(b,{onInvalidated:invalidate});});
         executionBackend=await entry.backend;
         if(typeof executionBackend?.close!=="function"||typeof executionBackend?.active!=="function"||typeof executionBackend?.invoke!=="function")throw Error("Trusted execution backend unavailable");
         if(closed||entry.disposal||invalidOwners.has(owner)||!executionBackend.active())throw Error("Native execution closed");
       }catch(error){
         if(!entry.workspace.qualified()||closed||entry.disposal||invalidOwners.has(owner))throw error;
         void entry.workspace.closeBinding(entry.primary);
         executionBackend=null;
       }
     }
     const member=memberOf.get(owner);
     const desktop=desktopForMember&&typeof member==="string"?desktopForMember(member):null;
     const desktopBinding=desktop?{tools:desktop.tools,call:(...args)=>
       liveEntry(owner)&&!revokingMembers.has(member)?desktop.call(...args):{status:"AUTH_REQUIRED"}}:null;
     return {proof:b.proof,executionBackend,...(desktopBinding?{desktop:desktopBinding}:{}),workspace:entry.workspace,primarySite:entry.primary,closeWorkspaceSite:waitCleanup,readArtifact:b.readArtifact??null,browserUi:b.ui??null,browserControlAvailable:b.browserControlAvailable,navigationRecoverable:b.navigationRecoverable,executeNativeOperation:b.executeNativeOperation??null,readTimeoutMs,onInvalidated:invalidate,initiallyAuthenticated:prepareNativeBinding!==null,onAudit:event=>record(owner,event),
       logoutBrowser:generic&&!entry.connectionOnly?()=>{
         if(!entry.browserLogout){
           const owner=entry.owner;
           if(native.get(owner)!==entry||entry.disposal||invalidOwners.has(owner))return false;
           terminalOwners.add(owner);
           invalidate("LOGOUT_START");
           entry.browserLogout=disposeNative(owner,"closed_logout").then(()=>{
             // Drain the terminal response even when cleanup could not be confirmed.
             void enrollment.revokeConnection(owner).catch(()=>{});
             return native.get(owner)!==entry;
           });
         }
         return entry.browserLogout;
       }:undefined,
       logoutCurrent:typeof b.logoutCurrent==="function"?async()=>{
         try{
           const deleted=await entry.workspace.discardBindingState(entry.primary);
           const result=await b.logoutCurrent();
           return deleted?result:null;
         }finally{invalidate("DISPOSED");}
       }:undefined,// The OAuth connection owns the public context like it owns the registered sites. An MCP session ends whenever a
       // client replaces or closes it (ChatGPT opens a new one per request burst), so ending it must not close the
       // context the client was just given. The connection's close, idle expiry and site_close end the context.
       dispose:async()=>{}};
   }catch(e){
     // Remove failed allocation, not a successfully allocated binding that
     // is already being disposed by a concurrent revocation.
     if(!entry.disposal){if(createExecutionBackend){invalidOwners.add(owner);enrollment.invalidateConnection(owner);}await disposeNative(owner).catch(()=>{});}
     throw e;
   }
 }
 async function restoreGrants(){
   if(grantStore===null)return;
   let restored;
   try{restored=await enrollment.restore();}catch{return;}
   for(const {id,extra} of restored.list)restoring.set(id,extra??false);
   const brought=new Map(),members=new Map(),limit=Math.min(approvalTimeoutMs,30000),deadline=Date.now()+Math.min(2*limit,60000);
   // A step that never settles must not hold the start; the abandoned work is cleaned up by the same paths as at runtime.
   const bounded=(work,ms)=>{let timer;return Promise.race([Promise.resolve(work).catch(()=>{}),new Promise(resolve=>{timer=setTimeout(resolve,ms);})]).finally(()=>clearTimeout(timer));};
   const parse=extra=>{try{const note=JSON.parse(extra??"");if(typeof note?.m==="string"&&typeof note.f==="string")return {member:note.m,print:note.f};}catch{}return null;};
   const fingerprint=member=>{try{const value=memberFingerprint(member);return typeof value==="string"?value:null;}catch{return null;}};
   for(const {id,extra} of restored.list){
     const stored=parse(extra);
     const current=stored===null?null:fingerprint(stored.member);
     let ok=false;
     if(stored!==null&&current!==null&&current===stored.print&&(members.get(stored.member)??0)<maxConnectionsPerMember&&Date.now()<deadline&&enrollment.hasGrant(id)){
       const controller=new AbortController();
       const request=Object.freeze({request_id:randomUUID(),client_id:"restored",redirect_uri:"urn:isoc:restored",resource,scope:"mcp:tools",connection_id:id,signal:controller.signal});
       let timer;
       try{
         ok=await Promise.race([prepareApproved(request,Object.freeze({member:stored.member,rehydrate:true,abort:()=>controller.abort()})).then(value=>value===true),
           new Promise(resolve=>{timer=setTimeout(()=>{controller.abort();resolve(false);},Math.max(1,Math.min(limit,deadline-Date.now())));})]);
         // The provider's own timer may have ended the grant while this one was being brought back.
         if(ok&&!enrollment.hasGrant(id))ok=false;
       }catch{ok=false;}finally{clearTimeout(timer);}
       if(!ok){controller.abort();if(native.has(id))await bounded(disposeNative(id),5000);}
     }
     restoring.delete(id);
     if(ok){members.set(stored.member,(members.get(stored.member)??0)+1);brought.set(id,stored);pinned.set(id,extra);continue;}
     // Not brought back: the stored copy goes so it cannot be tried again. The reason is a soft one, so a grant that merely
     // could not be restored costs the member a new authorization and nothing more; a member who is gone or whose invitation
     // changed also loses the stored sign-ins, as when that happens while the service runs.
     await bounded(enrollment.revokeConnection(id,"expired"),5000);
     if(stored!==null&&current!==stored.print&&sessionPersistence)await Promise.resolve().then(()=>revokeSessionState(stored.member)).catch(()=>{});
   }
   // The roster may have changed while the grants were being brought back.
   for(const [id,stored] of brought){
     if(fingerprint(stored.member)===stored.print)continue;
     await bounded(enrollment.revokeConnection(id),5000);
     if(sessionPersistence)await Promise.resolve().then(()=>revokeSessionState(stored.member)).catch(()=>{});
   }
   pinned.clear();
 }
 try{
   await restoreGrants();
   http=await openBrowserHttp({browserOperationTimeoutMs,createProductMcpServer,authorize:async token=>{const owner=await enrollment.authorizeToken(token);return owner&&!invalidOwners.has(owner)?owner:null;},
     createBinding:acquire,maxSessions,port,resourceMetadataUrl:metadata,authRouter:app,desktopLoginEnabled:desktopLoginRouter!==null,onReject:onDiagnostic,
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
   revokeMember,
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
 }catch(e){closed=true;consent?.close();await enrollment.close();await http?.close();throw e;}
}
