// Explicit operator-only lab proof; not an MCP catalog entry.
// Fixed named disposable chart, fixed mutations, no general API access.
import {settings} from "./target_settings.mjs";
import {approvedBuilds} from "./read_catalog.mjs";
const BASE="MCP-Test-Chart", CHANGED="MCP-Test-Chart-Renamed", DENIED="MCP-Test-Chart-Denied";

export async function browserChart({origin,approvedBuilds,role,action,custId,target,baseline,binding=null}){
 const validId=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
 const BASE="MCP-Test-Chart",CHANGED="MCP-Test-Chart-Renamed",DENIED="MCP-Test-Chart-Denied";
 const names=[BASE,CHANGED,DENIED];
 const admin=role==="admin",reader=role==="mcp-reader";
 if(location.origin!==origin||!validId(custId)||(!admin&&!reader))throw Error("Invalid chart scope");
 const allowed=admin?["discover","read","validate","change","restore"]:["read","deny"];
 if(!allowed.includes(action)||(binding!==null&&(typeof binding!=="string"||! /^[a-f0-9]{64}$/.test(binding))))throw Error("Invalid chart action");
 const request=async(path,method="GET",body)=>{
   const c=new AbortController(),timer=setTimeout(()=>c.abort(),8000);
   try{
     const r=await fetch(path,{method,credentials:"same-origin",redirect:"error",cache:"no-store",
       ...(body?{headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{}),signal:c.signal});
     if(r.status!==200){await r.body?.cancel();return {status:r.status};}
     if(!r.headers.get("content-type")?.toLowerCase().includes("application/json"))throw Error("Response type");
     const rd=r.body.getReader(),dec=new TextDecoder("utf-8",{fatal:true});let size=0,text="";
     try{
       for(;;){const {done,value}=await rd.read();if(done)break;
         size+=value.length;if(size>1048576){await rd.cancel();throw Error("Response bound");}
         text+=dec.decode(value,{stream:true});}
       return {status:r.status,data:JSON.parse(text+dec.decode())};
     }finally{rd.releaseLock();}
   }finally{clearTimeout(timer);}
 };
 const sha=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(v)))).map(x=>x.toString(16).padStart(2,"0")).join("");
 const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
 const b=await request("/auth/build_hash");
 if(b.status!==200||typeof b.data?.data!=="string"||!b.data.data||b.data.data.length>4096)throw Error("Wrong build");
 // This mixed mutation proof has no read-only operation definition.
 const digest=await sha(b.data.data);
 const apac=approvedBuilds?.[1];
 if(digest==="0bd0de6307f4144c20579350d78f8d0b3bf2f3da13858aefca7cf8a21bd7bdfc"&&
    apac?.build_sha256===digest&&origin==="https://poc-apac.stellarcyber.cloud"&&
    apac.origins.includes(origin)&&apac.effects.includes("read"))
   throw Error("OPERATION_UNAVAILABLE_ON_BUILD");
 if(digest!=="13005981173e2ed93fcca24a82df67ffb6670fb27a5e908dcd9dcfc912f2ed72"||
    approvedBuilds?.[0]?.build_sha256!==digest||approvedBuilds[0].effects!=="all")
   throw Error("Unsupported product build");
 const a=await request("/auth/is_authenticated");
 if(a.status!==200||a.data?.isAuthenticated!==true)return {status:"AUTH_REQUIRED"};
 const u=await request("/auth/getcurrentuser"), user=u.data?.data;
 if(u.status!==200||user?.name!==role||user?.user_role!=="root"||user?.profile_info?.name!==(admin?"super_admin":"user"))return {status:"ROLE_MISMATCH"};
 const matches=async d=>{
   if(!d||d.name!==role||d.user_role!=="root"||d.profile_info?.name!==(admin?"super_admin":"user")||typeof d.user_id!=="string"||!d.user_id||d.user_id.length>256)return false;
   const scope=[d.org_id,d.cust_id];if(scope.some(v=>v!==undefined&&v!==null&&(typeof v!=="string"||v.length>256)))return false;
   return await sha(JSON.stringify([d.user_id,d.name,d.user_role,...scope.map(x=>x??null)]))===binding;
 };
 const stillBound=async()=>{
   if(binding===null)return true; // historical fixture/PoC only
   const auth=await request("/auth/is_authenticated"),current=await request("/auth/getcurrentuser");
   return auth.status===200&&auth.data?.isAuthenticated===true&&current.status===200&&await matches(current.data?.data);
 };
 if(binding!==null&&!await matches(user))return {status:"AUTH_REQUIRED"};
 const query="?cust_id="+encodeURIComponent(custId);
 const listPath="/api/custom_objects/chart"+query;
 // The administrator establishes the exact tenant reference. The reader's
 // chart operation is tested without assuming access to tenant administration.
 if(admin){
   const tenant=await request("/api/tenants/"+encodeURIComponent(custId));
   if(tenant.status!==200||tenant.data?.data?.cust_id!==custId||tenant.data?.data?.cust_name!=="MCP-Test-A")return {status:"TENANT_UNCONFIRMED"};
 }
 if(action==="discover"){
   const l=await request(listPath);
   if(l.status!==200||!Array.isArray(l.data?.data))return {status:"LIST_UNAVAILABLE"};
   const hits=l.data.data.filter(x=>names.includes(x?.name));
   if(hits.length!==1||hits[0].name!==BASE||hits[0].cust_id!==custId||hits[0].object_type!=="chart"||!validId(hits[0].id))return {status:"TARGET_UNCONFIRMED"};
   if(!await stillBound())return {status:"AUTH_REQUIRED"};
   return {status:"OK",target:{id:hits[0].id,cust_id:custId}};
 }
 if(!target||target.cust_id!==custId||!validId(target.id))throw Error("Invalid target");
 const path="/api/custom_objects/chart/"+encodeURIComponent(target.id)+query;
 const read=async()=>{
   const r=await request(path),v=r.data?.data;
   if(r.status!==200)return {status:"READ_DENIED_OR_UNAVAILABLE",http:r.status};
   if(!v||v.id!==target.id||v.cust_id!==custId||v.object_type!=="chart"||!names.includes(v.name)||!v.data||typeof v.data!=="object")return {status:"TARGET_CHANGED"};
   const empty=x=>x===undefined||x===null||x===false||x===0||x===""||(Array.isArray(x)&&x.length===0)||(x&&typeof x==="object"&&!Array.isArray(x)&&Object.values(x).every(empty));
   if(["parent_list","in_use_chart","in_use_correlation","in_use_report","in_use_ath","root_use"].some(k=>!empty(v[k])))return {status:"OBJECT_IN_USE"};
   const {name,modified_at,modified_by,permissions,...content}=v;
   return {status:"OK",name,content:await sha(JSON.stringify(canonical(content))),
     full:await sha(JSON.stringify(canonical({...content,permissions})))};
 };
 const pre=await read();
 if(action==="read")return await stillBound()?pre:{status:"AUTH_REQUIRED"};
 if(!baseline||! /^[a-f0-9]{64}$/.test(baseline.content)||! /^[a-f0-9]{64}$/.test(baseline.full))throw Error("Missing baseline");
 const same=pre.status==="OK"&&pre.content===baseline.content&&(admin?pre.full===baseline.full:true);
 if(!same)return {status:"CONFLICT"};
 let name;
 if(action==="validate"||action==="change"){if(pre.name!==BASE)return {status:"CONFLICT"};name=CHANGED;}
 else if(action==="deny"){if(pre.name!==CHANGED)return {status:"CONFLICT"};name=DENIED;}
 else {if(![CHANGED,DENIED].includes(pre.name))return {status:"CONFLICT"};name=BASE;}
 // Only name is sent. No body cust_id, chart content, ACL or other settings.
 // The deployed controller's validate_only branch does not persist.
 if(!await stillBound())return {status:"AUTH_REQUIRED"};
 const w=await request(path+(action==="validate"?"&validate_only=true":""),"PUT",{name});
 return await stillBound()?{status:"HTTP",http:w.status}:{status:"OUTCOME_UNKNOWN"};
}

export async function exerciseNativeChart(adminPage,readerPage,origin,custId){
 origin=settings(origin).origin;
 return exerciseChartActions((role,action,target,baseline)=>{
   const page=role==="admin"?adminPage:readerPage;
   if(new URL(page.url()).origin!==origin)throw Error("Wrong origin");
   return page.evaluate(browserChart,{origin,approvedBuilds,role,action,custId,target,baseline});
 });
}
// Shared fixed batch. Only a trusted caller may supply the action adapter.
export async function exerciseChartActions(call){
 const out={target:"NOT_RUN",baseline:"NOT_RUN",validate_only:"NOT_RUN",admin_change:"NOT_RUN",reader_denial:"NOT_RUN",unchanged_after_denial:"NOT_RUN",restore:"NOT_RUN"};
 let target,base,attempted=false;
 const a=action=>call("admin",action,target,base),r=action=>call("mcp-reader",action,target,base);
 const same=(v,name)=>v?.status==="OK"&&v.name===name&&v.content===base.content&&v.full===base.full;
 try{
   const found=await a("discover");out.target=found.status;
   if(found.status!=="OK")return out;
   target=found.target;base=await a("read");
   if(base.status!=="OK"){out.baseline=base.status;return out;}
   if(base.name!==BASE){out.baseline="TARGET_CHANGED";return out;}
   const reader=await r("read");
   if(reader.status!=="OK"||reader.name!==BASE||reader.content!==base.content){out.baseline="READER_READ_MISMATCH";return out;}
   out.baseline="PASS";
   attempted=true; // Reconcile even an unexpected effect of validate_only.
   const dry=await a("validate");
   if(dry.status!=="HTTP"||dry.http!==200||!same(await a("read"),BASE)){out.validate_only=dry.status==="OUTCOME_UNKNOWN"?"OUTCOME_UNKNOWN":"FAIL";return out;}
   out.validate_only="PASS";
   const change=await a("change"),changed=await a("read");
   if(change.status!=="HTTP"||change.http!==200||!same(changed,CHANGED)){out.admin_change=change.status==="OUTCOME_UNKNOWN"?"OUTCOME_UNKNOWN":"FAIL";return out;}
   out.admin_change="PASS";
   const view=await r("read");
   if(view.status!=="OK"||view.name!==CHANGED||view.content!==base.content){out.reader_denial="READER_READ_MISMATCH";return out;}
   const reject=await r("deny"),afterReader=await r("read"),afterAdmin=await a("read");
   out.reader_denial=reject.status==="HTTP"&&reject.http===403&&afterReader.status==="OK"&&afterReader.name===CHANGED&&afterReader.content===base.content?"PASS":
      reject.status==="OUTCOME_UNKNOWN"?"OUTCOME_UNKNOWN":reject.status==="HTTP"&&reject.http===401||afterReader.status==="AUTH_REQUIRED"?"AUTH_REQUIRED":"FAIL";
   out.unchanged_after_denial=same(afterAdmin,CHANGED)?"PASS":"FAIL";
 }catch{out.error="OUTCOME_UNKNOWN";}
 finally{
   if(attempted){
     try{
       const current=await a("read");
       if(same(current,BASE))out.restore="ALREADY_ORIGINAL";
       else if(same(current,CHANGED)||same(current,DENIED)){
         const restored=await a("restore");
         out.restore=restored.status==="HTTP"&&restored.http===200&&same(await a("read"),BASE)?"PASS":"OUTCOME_UNKNOWN";
       }else out.restore="CONFLICT_OR_UNAVAILABLE";
     }catch{out.restore="OUTCOME_UNKNOWN";}
   }
 }
 return out;
}
