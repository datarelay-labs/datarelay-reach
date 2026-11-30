// Owner-designated lab accounts; read-only candidate, not an MCP catalog entry.
import {settings} from "./target_settings.mjs";
import {buildDigest} from "./read_catalog.mjs";
export const rolePlan=Object.freeze([
  Object.freeze({name:"admin",scope:"root",profile:"super_admin"}),
  Object.freeze({name:"mcp-reader",scope:"root",profile:"user"}),
  Object.freeze({name:"mcp-tenant",scope:"tenant",profile:"user"})
]);
export const tenantNames=Object.freeze(["MCP-Test-A","MCP-Test-B"]);

export async function browserRoleRead({origin,digest,role,targets,binding=null}){
  if(location.origin!==origin)throw Error("Wrong origin");
  const allowed=[
    {name:"admin",scope:"root",profile:"super_admin"},
    {name:"mcp-reader",scope:"root",profile:"user"},
    {name:"mcp-tenant",scope:"tenant",profile:"user"}
  ];
  const expected=allowed.find(x=>x.name===role);
  if(!expected||(binding!==null&&(typeof binding!=="string"||! /^[a-f0-9]{64}$/.test(binding))))throw Error("Unknown test role or binding");
  const names=["MCP-Test-A","MCP-Test-B"];
  const validId=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
  const read=async path=>{
    const c=new AbortController();
    const timer=setTimeout(()=>c.abort(),8000);
    try {
      const r=await fetch(path,{method:"GET",credentials:"same-origin",redirect:"error",cache:"no-store",signal:c.signal});
      if(r.status!==200){await r.body?.cancel();return {status:r.status};}
      if(!r.headers.get("content-type")?.toLowerCase().includes("application/json"))throw Error("Unexpected response type");
      const reader=r.body.getReader(), decoder=new TextDecoder("utf-8",{fatal:true});
      let size=0,body="";
      try {
        for(;;){
          const {done,value}=await reader.read();
          if(done)break;
          size+=value.length;
          if(size>262144){await reader.cancel();throw Error("Response too large");}
          body+=decoder.decode(value,{stream:true});
        }
        return {status:r.status,body:JSON.parse(body+decoder.decode())};
      }finally{reader.releaseLock();}
    }finally{clearTimeout(timer);}
  };
  const b=await read("/auth/build_hash");
  if(b.status!==200||typeof b.body?.data!=="string"||!b.body.data||b.body.data.length>4096)throw Error("Build unavailable");
  const sha=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(b.body.data)))).map(v=>v.toString(16).padStart(2,"0")).join("");
  if(sha!==digest)throw Error("Unsupported build");
  const a=await read("/auth/is_authenticated");
  if(a.status!==200||a.body?.isAuthenticated!==true)return {report:{authenticated:false},targets:null};
  const u=await read("/auth/getcurrentuser");
  const user=u.body?.data;
  const matches=async d=>{
    if(!d||d.name!==role||typeof d.user_id!=="string"||!d.user_id||d.user_id.length>256||d.user_role!==expected.scope)return false;
    const scope=[d.org_id,d.cust_id];
    if(scope.some(v=>v!==undefined&&v!==null&&(typeof v!=="string"||v.length>256)))return false;
    const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify([d.user_id,d.name,d.user_role,...scope.map(x=>x??null)]))))).map(x=>x.toString(16).padStart(2,"0")).join("");
    return fingerprint===binding;
  };
  if(binding!==null&&(u.status!==200||!await matches(user)))return {report:{authenticated:false,binding_invalid:true},targets:null};
  // Native Local login attaches the profile object; getCurrentUser returns
  // a sanitized copy of req.user. Compare exact internal built-in names.
  const profile=user?.profile_info?.name;
  const report={authenticated:true,identity_match:u.status===200&&user?.name===expected.name,
    scope_match:user?.user_role===expected.scope,
    privilege_match:profile===expected.profile,
    privilege_check:profile===expected.profile?"MATCH":typeof profile==="string"?"PROFILE_UNEXPECTED":"PROFILE_UNAVAILABLE",
    observed_profile:["super_admin","platform_admin","security_admin","user"].includes(profile)?profile:typeof profile==="string"?"OTHER":"UNAVAILABLE",
    metadata_check:"NOT_RUN"};
  // Identity and scope must match. A missing profile is not a role PASS,
  // but must not hide the native read-only outcome for designated lab targets.
  // This is evidence collection only; no writes or privilege grants.
  if(!report.identity_match||!report.scope_match)return {report,targets:null};
  const list=await read("/api/tenants?fields=cust_name,cust_id");
  report.list_http=list.status;
  const validList=list.status===200&&Array.isArray(list.body?.data);
  const hits=validList?names.map(n=>list.body.data.filter(x=>x?.cust_name===n)):null;
  if(hits){
    report.tenant_a_listed=hits[0].length===1;
    report.tenant_b_listed=hits[1].length===1;
    report.list_unambiguous=hits.every(x=>x.length<=1);
  }
  let selected=targets;
  if(role==="admin"){
    if(!report.list_unambiguous||!hits?.every(x=>x.length===1&&validId(x[0].cust_id)))return {report,targets:null};
    selected=hits.map(x=>x[0].cust_id);
  }
  if(!Array.isArray(selected)||selected.length!==2||!selected.every(validId)||selected[0]===selected[1])return {report,targets:null};
  report.metadata_check="OBSERVED";
  // Only exact identifiers from the admin's two designated lab tenants.
  for(let i=0;i<2;i++){
    const result=await read("/api/tenants/"+encodeURIComponent(selected[i]));
    const prefix=i?"tenant_b":"tenant_a";
    report[prefix+"_http"]=result.status;
    report[prefix+"_matched"]=result.status===200&&result.body?.data?.cust_id===selected[i]&&result.body?.data?.cust_name===names[i];
  }
  if(binding!==null){
    const auth=await read("/auth/is_authenticated"),current=await read("/auth/getcurrentuser");
    if(auth.status!==200||auth.body?.isAuthenticated!==true||current.status!==200||!await matches(current.body?.data))return {report:{authenticated:false,binding_invalid:true},targets:null};
  }
  return {report,targets:role==="admin"&&report.tenant_a_matched&&report.tenant_b_matched?selected:null};
}
export async function inspectRole(page,target,role,targets){
  const origin=settings(target).origin;
  if(!rolePlan.some(x=>x.name===role)||new URL(page.url()).origin!==origin)throw Error("Invalid role or origin");
  return page.evaluate(browserRoleRead,{origin,digest:buildDigest,role,targets});
}
export function summarizeRoles(reports){
 const valid=r=>r?.authenticated===true&&r.identity_match===true&&r.scope_match===true&&r.privilege_match===true;
 const admin=reports.admin, reader=reports["mcp-reader"], tenant=reports["mcp-tenant"];
 const both=r=>valid(r)&&r.list_http===200&&r.list_unambiguous&&r.tenant_a_listed&&r.tenant_b_listed&&r.tenant_a_matched&&r.tenant_b_matched;
 return {
   admin_reference:!!both(admin),
   root_user_read:!!(both(admin)&&both(reader)),
   tenant_identity_scope:!!valid(tenant),
   tenant_own_metadata_read:!!(valid(tenant)&&tenant.tenant_a_matched),
   tenant_other_metadata_not_listed:!!(valid(tenant)&&tenant.list_http===200&&tenant.list_unambiguous&&tenant.tenant_a_listed&&tenant.tenant_b_listed===false),
   tenant_other_metadata_denied:!!(both(admin)&&valid(tenant)&&tenant.tenant_a_matched&&[403,404].includes(tenant.tenant_b_http)),
   // No write proof or assertion about event/case/other business-data scopes.
   write_test:"NOT_RUN",business_data_scope:"NOT_RUN"
 };
}
