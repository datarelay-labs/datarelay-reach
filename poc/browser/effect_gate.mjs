// Generic browser effect boundary (P1-G). Product-independent: it classifies what the browser is doing from
// browser-set fetch metadata and the HTTP method, never from a page path or label. A product adapter may
// declare additional reviewed requests; this module never contains product routes.
import {createHash,randomUUID} from "node:crypto";

// Browser-native rendering resources. `Sec-Fetch-*` is set by Chromium and cannot be written by page script.
const renderDestinations=new Set(["script","style","font","image","audio","video","track","manifest"]);
const navigationDestinations=new Set(["document","iframe","frame"]);
const safeMethods=new Set(["GET","HEAD"]);

export function classifyRequest({method,fetchDest,fetchSite}){
 if(typeof method!=="string"||!safeMethods.has(method))return "effect";
 if(fetchSite!==undefined&&fetchSite!=="same-origin"&&fetchSite!=="none")return "effect";
 if(renderDestinations.has(fetchDest))return "render";
 if(navigationDestinations.has(fetchDest))return "navigation";
 if(fetchDest==="empty")return "read";
 return "effect";
}

// Descriptor shown to callers and logs: no query values, body, identifiers or credentials.
const mask=segment=>/^[A-Za-z0-9_.-]{1,32}$/u.test(segment)&&!/^[0-9a-f-]{24,}$/iu.test(segment)&&!/^\d{5,}$/u.test(segment)?segment:"?";
export function describeRequest({url,method,contentType,body,fetchDest},armed){
 const path="/"+url.pathname.split("/").filter(Boolean).slice(0,6).map(mask).join("/");
 return {method:String(method).slice(0,8),path:path.slice(0,96),class:classifyRequest({method,fetchDest,fetchSite:"same-origin"}),
   destination:typeof fetchDest==="string"?fetchDest.slice(0,16):"",armed:armed===true,
   body_bytes:body?.length??0,...(typeof contentType==="string"?{content_type:contentType.split(";")[0].slice(0,48)}:{})};
}

const bodyHash=body=>createHash("sha256").update(body??Buffer.alloc(0)).digest("hex");

// readTrust "declared": only adapter-declared reads and granted effects pass (default; no protocol assumption).
// readTrust "protocol": safe-method reads/navigations pass outside an armed AI action lease, because the owner
// accepts HTTP safe-method semantics for this destination. Unsafe methods and armed-lease requests still need a grant.
export function createEffectGate({adapter=null,readTrust="declared",graceMs=1500,maxBlocked=32,now=()=>Date.now()}={}){
 if(adapter!==null&&typeof adapter!=="function")throw Error("Invalid product adapter");
 if(!["declared","protocol"].includes(readTrust)||!Number.isSafeInteger(graceMs)||graceMs<0||graceMs>10000)throw Error("Invalid effect gate");
 let leases=0,graceUntil=0;
 const blocked=[],grants=new Map(),readScopes=new Set(),audit={allowed_effects:0,blocked:0};
 const inScope=pathname=>{for(const scope of readScopes)if(pathname===scope||pathname.startsWith(scope+"/"))return true;return false;};
 const armed=()=>leases>0||now()<graceUntil;
 function keyOf(request){return request.method+" "+request.url.pathname+request.url.search+" "+bodyHash(request.body);}
 function record(descriptor){
   audit.blocked++;
   if(blocked.length<maxBlocked)blocked.push({id:randomUUID(),...descriptor});
 }
 function allow(request){
   const cls=classifyRequest({method:request.method,fetchDest:request.fetchDest,fetchSite:request.fetchSite??"same-origin"});
   if(adapter&&adapter(request)===true)return true;
   if(cls==="render")return true;
   const grant=grants.get(keyOf(request));
   if(grant&&grant.expires>now()){
     if(--grant.uses<=0)grants.delete(keyOf(request));
     audit.allowed_effects++;
     return true;
   }
   if((cls==="read"||cls==="navigation")&&!(request.body?.length>0)&&inScope(request.url.pathname))return true;
   if(readTrust==="protocol"&&(cls==="read"||cls==="navigation")&&!armed()&&!(request.body?.length>0))return true;
   record(describeRequest(request,armed()));
   return false;
 }
 return Object.freeze({
   allow,
   // One action lease: effects raised by the action or its settling time are judged in the strict window.
   arm(){leases++;let ended=false;return ()=>{if(ended)return;ended=true;leases--;graceUntil=now()+graceMs;};},
   armed,
   // Exact confirmation: method, path+query and body digest bound, bounded lifetime, single use by default.
   grant({method,path,search="",body=null,uses=1,ttlMs=60000}){
     if(typeof method!=="string"||typeof path!=="string"||!path.startsWith("/")||!Number.isSafeInteger(uses)||uses<1||uses>8||
        !Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>300000)throw Error("Invalid exact effect grant");
     const key=method+" "+path+search+" "+bodyHash(body===null?null:Buffer.from(body));
     grants.set(key,{uses,expires:now()+ttlMs});
   },
   // Owner-approved read scope: safe-method reads and navigations below this path prefix (runtime, bounded).
   permitReads(prefixes){
     if(!Array.isArray(prefixes)||prefixes.length>32||!prefixes.every(prefix=>typeof prefix==="string"&&/^\/[A-Za-z0-9/_.-]{0,128}$/u.test(prefix)&&!prefix.includes("..")))
       throw Error("Invalid read scope");
     for(const prefix of prefixes)readScopes.add(prefix.replace(/\/+$/u,"")||"/");
   },
   drainBlocked(){return blocked.splice(0,blocked.length);},
   stats:()=>({...audit,pending:blocked.length}),
   close(){grants.clear();readScopes.clear();blocked.length=0;}
 });
}
