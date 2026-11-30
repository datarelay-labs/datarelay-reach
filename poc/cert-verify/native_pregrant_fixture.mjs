// Credential-free actual DP pre-grant test. The trusted test callback only
// permits opening an anonymous read-only browser; it never approves a grant.
import {randomBytes,createHash} from "node:crypto";
import {openNativeRuntime} from "./runtime_service.mjs";
export async function verifyNativePregrant(createBinding){
 const resource="https://dp.isoc.ooo/mcp",redirect="https://fixture.invalid/callback";
 let open=0,disposed=0,anonymous=false,denial=false,verified=false,reads=0,allow=false;
 const gateway=await openNativeRuntime({resource,redirects:[redirect],maxSessions:1,approvalTimeoutMs:12000,cleanupTimeoutMs:3000,
   nativeLoginWaitMs:300,nativeLoginPollMs:100,browserConsent:true,controller:{ready:async()=>true,approve:async()=>allow,close:async()=>{},
   prepareNativeBinding:async(request,onClosed)=>{
     open++;const binding=await createBinding(onClosed,request.signal);
     try{
       anonymous=(await binding.proof.status()).authenticated===false;
       denial=(await binding.anonymousDenial()).denied===true;
       verified=binding.stats().verified>0;
       return {...binding,proof:{...binding.proof,status:async()=>{reads++;return binding.proof.status();}},dispose:async()=>{await binding.dispose();disposed++;}};
     }catch(e){await binding.dispose();throw e;}
   }}});
 const base=new URL(gateway.url).origin;
 try{
   const registration=await fetch(base+"/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:"none"})});
   if(registration.status!==201)throw Error("Fixture client registration failed");
   const client=await registration.json(),verifier=randomBytes(32).toString("base64url"),challenge=createHash("sha256").update(verifier).digest("base64url");
   const args={client_id:client.client_id,redirect_uri:redirect,response_type:"code",code_challenge:challenge,code_challenge_method:"S256",resource};
   const authorize=async(decision="approve")=>{
     const page=await fetch(base+"/authorize?"+new URLSearchParams(args),{redirect:"manual"});if(page.status!==200)throw Error("Consent unavailable");
     const html=await page.text(),request=html.match(/name="request" value="([A-Za-z0-9_-]{43})"/)?.[1];if(!request)throw Error("Consent request unavailable");
     const r=await fetch(base+"/authorize",{method:"POST",redirect:"manual",headers:{Origin:new URL(resource).origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({request,decision})});
     const location=r.headers.get("location");await r.body?.cancel();return location?new URL(location):null;
   };
   const reject=loc=>loc?.searchParams.get("error")==="access_denied"&&!loc.searchParams.has("code");
   const consent_denied=reject(await authorize("deny"))&&reject(await authorize())&&open===0;
   allow=true;
   const anonymous_denied=reject(await authorize())&&open===1&&disposed===1&&reads>=1;
   const mcp=await fetch(gateway.url,{headers:{Authorization:"Bearer "+randomBytes(32).toString("base64url")}});
   const unissued_token_denied=mcp.status===401;await mcp.body?.cancel();
   const report={consent_denied,anonymous_denied,unissued_token_denied,native_anonymous:anonymous,native_protected_denied:denial,certificate_verified:verified,disposed:disposed===1,no_execution_before_auth:gateway.stats().runtimeStarts===0,credentials_submitted:false};
   return {...report,pass:Object.entries(report).filter(([key])=>key!=="credentials_submitted").every(([,v])=>v===true)};
 }finally{await gateway.close();}
}
