// A single DP and bounded development enrollments. Private loopback only.
// Trusted runtime supplies operator consent and a dedicated native binding.
import express from "express";
import {mcpAuthRouter,createOAuthMetadata} from "@modelcontextprotocol/sdk/server/auth/router.js";
import {createEnrollmentProvider} from "./enrollment_provider.mjs";
import {openPrivateHttp} from "./private_http.mjs";
export async function openRemoteGateway({resource,redirects,approve,createNativeBinding,prepareNativeBinding=null,port=0,maxSessions=1,consentRouter=null,onDiagnostic=null,approvalTimeoutMs=60000,validationTimeoutMs=15000,cleanupTimeoutMs=5000}){
 if(!Number.isSafeInteger(cleanupTimeoutMs)||cleanupTimeoutMs<1||cleanupTimeoutMs>120000||typeof approve!=="function"||(prepareNativeBinding===null?typeof createNativeBinding!=="function":typeof prepareNativeBinding!=="function"||createNativeBinding!==undefined)||(consentRouter!==null&&typeof consentRouter!=="function"))throw Error("Trusted native binding factory required");
 let http,closed=false;
 const native=new Map();
 const preparing=new Set();
 const u=new URL(resource),issuer=new URL(u.origin+"/"),metadata=new URL("/.well-known/oauth-protected-resource/mcp",issuer).href;
 async function disposeNative(owner){
   const entry=native.get(owner);if(!entry)return;
   if(!entry.disposal)entry.disposal=(async()=>{
     try{const b=await entry.binding;await b.dispose?.();}
     finally{if(native.get(owner)===entry)native.delete(owner);}
   })();
   // Return within the configured deadline even if the trusted factory has
   // not settled. The reserved entry remains until disposal really finishes.
   // A late binding is disposed by the existing promise, never published.
   let timer;
   try{return await Promise.race([entry.disposal,new Promise(resolve=>{timer=setTimeout(resolve,cleanupTimeoutMs);})]);}
   finally{clearTimeout(timer);}
 }
 async function verifyPrepared(owner){
   const entry=native.get(owner);
   if(!entry||entry.disposal||closed)return false;
   try{
     const binding=await entry.binding;
     const status=await binding.proof.status();
     return !closed&&!entry.disposal&&native.get(owner)===entry&&status?.authenticated===true&&status.current_user_read===true;
   }catch{return false;}
 }
 async function approveNative(request){
   if(await approve(request)!==true||closed||request.signal.aborted)return false;
   const owner=request.connection_id;
   if(native.has(owner)||native.size>=maxSessions)return false;
   const entry={binding:Promise.resolve().then(()=>prepareNativeBinding(request,()=>{void enrollment.revokeConnection(owner).catch(()=>{});void disposeNative(owner).catch(()=>{});}))};
   native.set(owner,entry);preparing.add(owner);
   try{
     const verified=await verifyPrepared(owner);
     return verified&&!request.signal.aborted;
   }finally{preparing.delete(owner);}
 }
 const enrollment=createEnrollmentProvider({resource,allowedRedirects:redirects,
   approve:prepareNativeBinding?approveNative:approve,maxGrants:maxSessions,approvalTimeoutMs,validationTimeoutMs,
   onAbandon:prepareNativeBinding?disposeNative:async()=>{},
   validateGrant:prepareNativeBinding?verifyPrepared:async()=>true,
   onRevoke:async id=>{try{await http?.revokeOwner(id);}finally{await disposeNative(id);}}});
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
     authorization_response_iss_parameter_supported:true});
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
 if(consentRouter!==null)app.use("/authorize",consentRouter);
 app.use(mcpAuthRouter(options));
 async function acquire(owner){
   // A new MCP transport is NOT a new product session. The authenticated
   // OAuth connection owns the native binding, not the MCP session ID.
   let entry=native.get(owner);
   if(!entry){
     if(prepareNativeBinding)throw Error("Verified native binding missing");
     entry={binding:Promise.resolve().then(()=>createNativeBinding(owner,()=>enrollment.revokeConnection(owner)))};
     native.set(owner,entry);
   }
   try{
     const b=await entry.binding;
     if(closed||entry.disposal||preparing.has(owner))throw Error("Native connection closed");
     return {proof:b.proof,logoutCurrent:b.logoutCurrent,dispose:async()=>{}};
   }catch(e){
     // Remove failed allocation, not a successfully allocated binding that
     // is already being disposed by a concurrent revocation.
     if(!entry.disposal){await disposeNative(owner).catch(()=>{});}
     throw e;
   }
 }
 try{
   http=await openPrivateHttp({authorize:enrollment.authorizeToken,
     createBinding:acquire,maxSessions,port,resourceMetadataUrl:metadata,authRouter:app,onReject:onDiagnostic,
     allowedOrigins:[u.origin,...new Set(redirects.map(r=>new URL(r).origin))]});
   return Object.freeze({url:http.url,close:async()=>{
     if(closed)return;closed=true;
     try{await enrollment.close();}finally{await http.close();await Promise.allSettled([...native.keys()].map(disposeNative));}
   }});
 }catch(e){await enrollment.close();await http?.close();throw e;}
}
