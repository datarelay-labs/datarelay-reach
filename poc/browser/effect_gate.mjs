// Generic browser effect boundary (P1-G). Product-independent: it classifies what the browser is doing from
// browser-set fetch metadata and the HTTP method, never from a page path or label. A product adapter may
// declare additional reviewed requests; this module never contains product routes.
import {createHash,randomUUID} from "node:crypto";
import {createRequestPathLabel} from "./request_path_label.mjs";

// Browser-native rendering resources. Fetch metadata describes the request, not its server-side effect.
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
export function describeRequest({url,method,body,fetchDest,fetchSite},armed,labelPath=createRequestPathLabel()){
 const path=labelPath(url.pathname);
 return {method:String(method).slice(0,8),path,class:classifyRequest({method,fetchDest,fetchSite}),
   destination:typeof fetchDest==="string"?fetchDest.slice(0,16):"",armed:armed===true,
   body_bytes:body?.length??0};
}

const bodyHash=body=>createHash("sha256").update(body??Buffer.alloc(0)).digest("hex");

// A request needs the same evidence during background rendering and during an action lease.
export function createEffectGate({adapter=null,graceMs=1500,maxBlocked=32,now=()=>Date.now(),labelPath=createRequestPathLabel()}={}){
 if(adapter!==null&&typeof adapter!=="function")throw Error("Invalid product adapter");
 if(!Number.isSafeInteger(graceMs)||graceMs<0||graceMs>10000)throw Error("Invalid effect gate");
 let leases=0,graceUntil=0;
 const blocked=[],grants=new Map(),readScopes=new Set(),audit={allowed_effects:0,blocked:0};
 const inScope=pathname=>{for(const scope of readScopes)if(pathname===scope||pathname.startsWith(scope+"/"))return true;return false;};
 const armed=()=>leases>0||now()<graceUntil;
 function keyOf(request){return JSON.stringify([request.method,request.url.pathname+request.url.search,
   bodyHash(request.body),request.nativeEffect??null]);}
 function record(descriptor){
   audit.blocked++;
   if(blocked.length<maxBlocked)blocked.push({id:randomUUID(),...descriptor});
 }
 function allow(request){
   const cls=classifyRequest({method:request.method,fetchDest:request.fetchDest,fetchSite:request.fetchSite??"same-origin"});
   if(adapter&&adapter(request)===true)return true;
   const grant=grants.get(keyOf(request));
   if(grant&&grant>now()&&(request.nativeEffect===undefined||request.contentType==="application/json")){
     grants.delete(keyOf(request));
     audit.allowed_effects++;
     return true;
   }
   if(cls!=="effect"&&!(request.body?.length>0)&&inScope(request.url.pathname))return true;
   record(describeRequest(request,armed(),labelPath));
   return false;
 }
 return Object.freeze({
   allow,
   // One action lease: effects raised by the action or its settling time are judged in the strict window.
   arm(){leases++;let ended=false;return ()=>{if(ended)return;ended=true;leases--;graceUntil=now()+graceMs;};},
   armed,
   // Exact confirmation: method, path+query and body digest bound, bounded lifetime, single use by default.
   grant({method,path,search="",body=null,nativeEffect=null,ttlMs=60000}){
     if(typeof method!=="string"||typeof path!=="string"||!path.startsWith("/")||
        (nativeEffect!==null&&(typeof nativeEffect!=="string"||!/^[a-f0-9-]{36}$/u.test(nativeEffect)))||
        !Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>300000)throw Error("Invalid exact effect grant");
     const key=keyOf({method,url:{pathname:path,search},body:body===null?null:Buffer.from(body),nativeEffect});
     const expiry=now()+ttlMs;
     grants.set(key,expiry);
     return ()=>{if(grants.get(key)===expiry)grants.delete(key);};
   },
   clearGrants:()=>grants.clear(),
   // Trusted read declaration for endpoints whose server-side effects have been checked.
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
