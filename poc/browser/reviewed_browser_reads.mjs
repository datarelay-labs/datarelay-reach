// Private operator-reviewed contracts. Ordinary contracts take effect after
// native hand-back. Other contracts require the trusted member's approval.
import {createHash} from "node:crypto";
import {settings} from "./target_settings.mjs";
import {buildDigest} from "./read_catalog.mjs";
import {validEffectContract} from "./reviewed_effect.mjs";
import {validUploadContract} from "./reviewed_upload.mjs";
import {validDownloadSpec} from "./reviewed_download.mjs";

const destinations=new Set(["document","iframe","empty","script","style","font","image","audio","video","track","manifest"]);
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
 Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const digest=value=>typeof value==="string"&&/^[a-f0-9]{64}$/u.test(value);
const tenantSearch=/^\?cust_id=(?!all-tenants$)([A-Za-z0-9_-]{1,128})$/u;
const id=value=>typeof value==="string"&&/^[a-z][a-z0-9_-]{0,63}$/u.test(value);
const pathname=value=>typeof value==="string"&&/^\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/u.test(value)&&
 !value.split("/").some(segment=>segment==="."||segment==="..");

// A typed segment can represent reviewed object reads without admitting a
// prefix, an arbitrary regular expression, or route names in place of IDs.
const uuid=/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;
const matchesPath=(candidate,pattern)=>{
 if(!pattern.includes("/{uuid}"))return candidate===pattern;
 const actual=candidate.split("/"),expected=pattern.split("/");
 return actual.length===expected.length&&expected.every((segment,index)=>
  segment==="{uuid}"?uuid.test(actual[index]):segment===actual[index]);
};
const loginPaths=new Set(["/login","/checkauthentication","/landing","/mfaverify","/mfasetup","/totp","/backupcode","/logout"]);
const ordinaryRead=({path,destination})=>{
 const lower=path.toLowerCase();
 return !loginPaths.has(lower)&&!/^\/(?:auth|local|api\/auth)(?:\/|$)/u.test(lower)&&destination!=="iframe"&&
  (destination!=="document"||!/^\/api(?:\/|$)/u.test(lower));
};
const contractPath=(path,ordinary)=>pathname(path)||(ordinary&&typeof path==="string"&&path.includes("/{uuid}")&&
 pathname(path.replaceAll("/{uuid}","/validated-id"))&&path.split("/").every(segment=>
  !segment.includes("{")&&!segment.includes("}")||segment==="{uuid}"));

export function reviewedBrowserReads(entries=[]){
 if(!Array.isArray(entries)||entries.length>32)throw Error("Invalid reviewed browser reads");
 const ids=new Set();
 return Object.freeze(entries.map(entry=>{
  const ordinary=entry?.activation==="ordinary";
  const hasUploads=!ordinary&&Object.hasOwn(entry??{},"uploads");
  const hasEffects=!ordinary&&Object.hasOwn(entry??{},"effects");
  if(!exact(entry,["id","origin","pin","build_sha256","reads",...(ordinary?["activation"]:[]),...(hasUploads?["uploads"]:[]),...(hasEffects?["effects"]:[])])||!id(entry.id)||ids.has(entry.id)||
     !digest(entry.build_sha256)||!Array.isArray(entry.reads)||
     entry.reads.length<1||entry.reads.length>128)throw Error("Invalid reviewed browser read contract");
  const target=settings(entry.origin,entry.pin);
  if(target.origin!==entry.origin||!target.pin)throw Error("Invalid reviewed browser target");
  ids.add(entry.id);
  const reads=entry.reads.map(read=>{
   const scopedQuery=ordinary&&read?.query==="native_cust_id"&&read.method==="GET"&&read.destination==="empty";
   // POST reads require independent review of the exact JSON request and native tenant.
   const readPost=ordinary&&read?.method==="POST"&&read.destination==="empty"&&
     pathname(read.path)&&digest(read.body_sha256)&&digest(read.tenant_sha256)&&read.content_type==="application/json";
   // Pixel delivery is distinct from permission to observe frame semantics.
   const frameCapture=!ordinary&&read?.capture===true&&read.method==="GET"&&read.destination==="iframe"&&
     typeof read.path==="string"&&ordinaryRead({path:read.path,destination:"document"});
   const download=!ordinary&&read?.method==="GET"&&read.destination==="empty"&&
     typeof read.path==="string"&&ordinaryRead(read)&&validDownloadSpec(read.download);
   if(!exact(read,["method","path","destination",...(scopedQuery?["query"]:[]),...(frameCapture?["capture"]:[]),...(download?["download"]:[]),...(readPost?["body_sha256","tenant_sha256","content_type"]:[])])||!["GET","HEAD",...(readPost?["POST"]:[])].includes(read.method)||
      !contractPath(read.path,ordinary)||!destinations.has(read.destination)||ordinary&&!ordinaryRead(read))
    throw Error("Invalid reviewed browser request");
   return Object.freeze({...read,...(download?{download:Object.freeze({...read.download})}:{})});
  });
  if(!reads.some(read=>read.destination==="document"&&read.method==="GET"))throw Error("Reviewed browser document required");
  let uploads;
  if(hasUploads){
   if(!Array.isArray(entry.uploads)||entry.uploads.length<1||entry.uploads.length>4)throw Error("Invalid reviewed upload contract");
   const uploadIds=new Set();
   uploads=Object.freeze(entry.uploads.map(item=>{
    if(!validUploadContract(item)||uploadIds.has(item.id)||!pathname(item.document)||!pathname(item.path)||
       !ordinaryRead({path:item.path,destination:"empty"})||!ordinaryRead({path:item.document,destination:"document"})||
       !reads.some(read=>read.method==="GET"&&read.destination==="document"&&read.path===item.document))
      throw Error("Invalid reviewed upload contract");
    uploadIds.add(item.id);return Object.freeze({...item});
   }));
  }
  let effects;
  if(hasEffects){
   if(!Array.isArray(entry.effects)||entry.effects.length<1||entry.effects.length>4)throw Error("Invalid reviewed effect contract");
   const effectIds=new Set();
   effects=Object.freeze(entry.effects.map(item=>{
    if(!validEffectContract(item)||effectIds.has(item.id)||!pathname(item.document)||!pathname(item.path)||
       !ordinaryRead({path:item.path,destination:"empty"})||!ordinaryRead({path:item.document,destination:"document"})||
       !reads.some(r=>r.method==="GET"&&r.destination==="document"&&r.path===item.document))
     throw Error("Invalid reviewed effect contract");
    effectIds.add(item.id);return Object.freeze({...item});
   }));
  }
  return Object.freeze({...entry,reads:Object.freeze(reads),...(uploads?{uploads}:{}),...(effects?{effects}:{})});
 }));
}

export function createReviewedBrowserScope(contracts,origin,pin){
 const matching=contracts.filter(contract=>contract.origin===origin&&contract.pin===pin&&contract.build_sha256===buildDigest);
 const eligible=matching.filter(contract=>contract.activation!=="ordinary");
 const ordinary=matching.filter(contract=>contract.activation==="ordinary").flatMap(contract=>contract.reads);
 const reads=eligible.flatMap(contract=>contract.reads);
 let activeId=null,activeReads=[],activeUploads=[],activeEffects=[],ordinaryEnabled=false,closed=false,tenantDigest=null;
 function queryMatches(rule,search,tenant=tenantDigest){
  if(rule===undefined)return search==="";
  if(!tenant)return false;
  const value=tenantSearch.exec(search)?.[1];
  return !!value&&createHash("sha256").update(value).digest("hex")===tenant;
 }
 const postEffectConflict=path=>eligible.some(contract=>(contract.effects??[]).some(e=>e.path===path&&e.method==="POST")||
   (contract.uploads??[]).some(u=>u.path===path));
 const ordinaryRequest=(request,tenant)=>{
   const {url,method,fetchDest,fetchSite,body,contentType,nativeEffect}=request;
   if(closed||url.origin!==origin||url.username||url.password||url.hash||nativeEffect!==undefined||
      !["same-origin","none"].includes(fetchSite))return false;
   return ordinary.some(read=>{
     if(read.method!==method||read.destination!==fetchDest||!matchesPath(url.pathname,read.path)||
        !queryMatches(read.query,url.search,tenant))return false;
     if(method!=="POST")return !(body?.length>0);
     if(fetchSite!=="same-origin"||!tenant||read.tenant_sha256!==tenant||postEffectConflict(url.pathname)||
        contentType!=="application/json"||!Buffer.isBuffer(body)||body.length===0||body.length>65536)return false;
     try{
       const parsed=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(body));
       return parsed!==null&&Object.getPrototypeOf(parsed)===Object.prototype&&
         createHash("sha256").update(body).digest("hex")===read.body_sha256;
     }catch{return false;}
   });
 };
 const allowed=(method,path,destination,search="")=>
  search===""&&activeReads.some(read=>!read.download&&read.method===method&&read.destination===destination&&read.path===path)||
  ordinaryEnabled&&ordinary.some(read=>read.method===method&&read.destination===destination&&matchesPath(path,read.path)&&
   queryMatches(read.query,search));
 const document=path=>typeof path==="string"&&allowed("GET",path,"document");
 function framePath(value){
   let url;
   try{url=new URL(value);}catch{return null;}
   return url.origin===origin&&!url.username&&!url.password&&!url.search&&!url.hash?url.pathname:null;
 }
 const clear=()=>{activeId=null;activeReads=[];activeUploads=[];activeEffects=[];};
 return Object.freeze({
  enableOrdinary:nativeTenantDigest=>{
   if(closed||ordinaryEnabled)return;
   ordinaryEnabled=true;
   tenantDigest=digest(nativeTenantDigest)?nativeTenantDigest:null;
  },
  close:()=>{closed=true;ordinaryEnabled=false;tenantDigest=null;clear();},
  choices:()=>eligible.map(({id,reads,uploads=[],effects=[]})=>{
   const frames=reads.filter(read=>read.capture===true).map(read=>read.path);
   const downloads=reads.filter(read=>read.download).map(read=>({path:read.path,...read.download}));
   return {id,pages:reads.filter(read=>read.destination==="document").map(read=>read.path),
     ...(frames.length?{capture_frames:frames}:{}),...(downloads.length?{downloads}:{}),...(uploads.length?{uploads}:{}),...(effects.length?{effects}:{})};
  }),
  activate:id=>{
   if(closed)return false;
   if(id==="*"&&eligible.length>1){
    activeReads=reads;
    activeUploads=eligible.flatMap(contract=>contract.uploads??[]);
    activeEffects=eligible.flatMap(contract=>contract.effects??[]);
   }else{
    const contract=eligible.find(candidate=>candidate.id===id);
    if(!contract)return false;
    activeReads=contract.reads;
    activeUploads=contract.uploads??[];
    activeEffects=contract.effects??[];
   }
   activeId=id;
   return true;
  },
  activeId:()=>activeId,
  clear,
  document,
  frame:value=>{const path=framePath(value);return path!==null&&allowed("GET",path,"iframe");},
  captureFrame:value=>{
   const path=framePath(value);
   return !closed&&path!==null&&activeReads.some(read=>read.method==="GET"&&read.destination==="iframe"&&
     read.path===path&&read.capture===true);
  },
  effectContract:(document,id)=>{
   const path=framePath(document);
   if(closed||path===null)return null;
   const matches=activeEffects.filter(e=>e.document===path&&e.id===id);
   return matches.length===1?matches[0]:null;
  },
  effectsFor:document=>{const path=framePath(document);return closed||path===null?[]:activeEffects.filter(e=>e.document===path)
    .map(({id,control,summary,impact})=>({id,control,summary,impact}));},
  effectTarget:r=>r.url.origin===origin&&eligible.some(c=>(c.effects??[]).some(e=>e.method===r.method&&e.path===r.url.pathname)),
  uploadContract:(document,action,field)=>{
   const page=framePath(document),path=framePath(action);
   if(closed||page===null||path===null)return null;
   const matches=activeUploads.filter(item=>item.document===page&&item.path===path&&item.field===field);
   return matches.length===1?matches[0]:null;
  },
  uploadTarget:value=>{const path=framePath(value);return path!==null&&activeUploads.some(item=>item.path===path);},
  downloadContract:value=>{
   const path=framePath(value);
   if(closed||path===null)return null;
   const matches=activeReads.filter(read=>read.method==="GET"&&read.destination==="empty"&&read.path===path&&read.download);
   return matches.length===1?matches[0].download:null;
  },
  // Before exclusive hand-back, use only existing ordinary render/data rules
  // with a freshly proved native tenant. No document, frame, manual or effect authority.
  allowInitialization:(request,nativeTenantDigest)=>!["document","iframe","frame"].includes(request.fetchDest)&&
   ordinaryRequest(request,digest(nativeTenantDigest)?nativeTenantDigest:null),
  allow:request=>{
   if(closed)return false;
   if(ordinaryEnabled&&ordinaryRequest(request,tenantDigest))return true;
   const {url,method,fetchDest,fetchSite,body}=request;
   return ["GET","HEAD"].includes(method)&&url.origin===origin&&!url.username&&!url.password&&!url.hash&&
     !(body?.length>0)&&["same-origin","none"].includes(fetchSite)&&url.search===""&&
     activeReads.some(read=>!read.download&&read.method===method&&read.destination===fetchDest&&read.path===url.pathname);
  }
 });
}
