// Trusted operator identity binding around a dedicated native browser adapter.
// No identity fingerprint, user data or credentials are returned to MCP.
export function bindNativeIdentity(proof,expected){
 if(typeof proof?.identityBinding!=="function"||typeof proof?.status!=="function"||
    typeof expected!=="string"||!expected)throw Error("Trusted account required");
 let binding=null,invalid=false;
 async function verify(){
   if(invalid)return {authenticated:false,binding_invalid:true};
   const snapshot=binding;
   const v=await proof.identityBinding(expected,snapshot);
   if(invalid)return {authenticated:false,binding_invalid:true};
   if(v?.authenticated===false){
     if(binding)invalid=true;
     return {authenticated:false,...(invalid?{binding_invalid:true}:{})};
   }
   if(v?.authenticated!==true||v.identity_match!==true||v.current_user_read!==true){
     if(v?.identity_match===false||binding)invalid=true;
     return {authenticated:false,...(invalid?{binding_invalid:true}:{})};
   }
   // Two initial proofs may overlap. Both must agree with the exact first
   // committed identity, not merely the originally requested username.
   if(snapshot===null){
     if(typeof v.binding!=="string"||!/^[a-f0-9]{64}$/.test(v.binding)|| (binding!==null&&binding!==v.binding)){invalid=true;return {authenticated:false,binding_invalid:true};}
     binding=v.binding;
   }else if(binding!==snapshot){invalid=true;return {authenticated:false,binding_invalid:true};}
   return {authenticated:true,current_user_read:true};
 }
 async function status(){
   if(invalid)return {authenticated:false,binding_invalid:true};
   const v=await proof.status();
   if(invalid)return {authenticated:false,binding_invalid:true};
   if(v?.authenticated===false){if(binding)invalid=true;return {authenticated:false,...(invalid?{binding_invalid:true}:{})};}
   if(v?.authenticated!==true)throw Error("Unrecognized native status");
   return await verify();
 }
 // Trusted acceptance runner only. Do not register these candidates as tools.
 // The native evaluator checks exact build and identity again before and
 // after the read. Keep the fingerprint in this closure, never in results.
 async function inspectSystemCandidate(id){
   if(!["system.version","system.info"].includes(id)||typeof proof.inspectSystem!=="function")return {status:"UNVERIFIED_OPERATION"};
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     const value=await proof.inspectSystem(id,expected,binding);
     if(value?.status==="AUTH_REQUIRED"){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"AUTH_REQUIRED"};
     if(value?.status==="FORBIDDEN")return {status:"FORBIDDEN"};
     if(value?.status!=="OK")return {status:"UPSTREAM_ERROR"};
     if(id==="system.version"&&typeof value.data?.software_version==="string"&&/^[0-9][A-Za-z0-9._-]{0,95}$/.test(value.data.software_version))return {status:"OK",data:{software_version:value.data.software_version}};
     if(id==="system.info"&&typeof value.data?.is_dark_site==="boolean")return {status:"OK",data:{is_dark_site:value.data.is_dark_site}};
     return {status:"UPSTREAM_ERROR"};
   }catch{return {status:invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 // Private lab acceptance only; caller supplies admin-discovered references
 // in the same process, not model parameters or a public tool.
 async function inspectRoleCandidate(targets=null){
   if(typeof proof.inspectRole!=="function")return {status:"UNVERIFIED_OPERATION"};
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     const value=await proof.inspectRole(expected,binding,targets);
     if(value?.report?.binding_invalid===true||value?.report?.authenticated===false){invalid=true;return {status:"AUTH_REQUIRED"};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:"AUTH_REQUIRED"};
     if(value?.report?.authenticated!==true)return {status:"UPSTREAM_ERROR"};
     return {status:"OK",report:value.report,targets:value.targets??null};
   }catch{return {status:invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 // Explicit lab-only chart acceptance adapter. The private coordinator
 // supplies fixed action names and native-discovered object references.
 async function inspectChartCandidate(action,custId,target,baseline){
   const write=["validate","change","deny","restore"].includes(action);
   if(typeof proof.inspectChart!=="function"||!["discover","read","validate","change","deny","restore"].includes(action))return {status:"UNVERIFIED_OPERATION"};
   let dispatched=false;
   try{
     if((await status()).authenticated!==true||invalid||!binding)return {status:"AUTH_REQUIRED"};
     dispatched=true;
     const value=await proof.inspectChart(expected,binding,action,custId,target,baseline);
     if(value?.status==="AUTH_REQUIRED"||value?.status==="ROLE_MISMATCH"){invalid=true;return {status:value.status};}
     if(invalid||(await status()).authenticated!==true||invalid)return {status:write?"OUTCOME_UNKNOWN":"AUTH_REQUIRED"};
     return value;
   }catch{return {status:write&&dispatched?"OUTCOME_UNKNOWN":invalid?"AUTH_REQUIRED":"UPSTREAM_ERROR"};}
 }
 return Object.freeze({status,compareVisibleIdentifier:()=>verify(),inspectSystemCandidate,
   ...(typeof proof.inspectRole==="function"?{inspectRoleCandidate}:{}),
   ...(typeof proof.inspectChart==="function"?{inspectChartCandidate}:{})});
}
