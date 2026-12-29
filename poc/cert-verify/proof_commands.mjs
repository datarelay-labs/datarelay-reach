// Trusted main-process proof adapter. No credentials, URLs, headers or native
// user attributes cross this fixed protocol. Not a login surface.
export function createProofCommands(binding){
 if(typeof binding?.proof?.status!=="function"||typeof binding?.proof?.compareVisibleIdentifier!=="function"||typeof binding.dispose!=="function")throw Error("Trusted proof adapter required");
 let everAuthenticated=false,invalid=false,logout,disposal;
 const dispose=()=>disposal??=(async()=>{try{await binding.dispose();return "disposed";}catch{return "disposal_failed";}})();
 function outcome(v){
  if(v?.binding_invalid===true){invalid=true;return "identity_lost";}
  if(v?.authenticated===false){if(everAuthenticated){invalid=true;return "identity_lost";}return "anonymous";}
  if(v?.authenticated===true&&v.current_user_read===true){everAuthenticated=true;return "authenticated";}
  invalid=true;return "identity_lost";
 }
 async function command(cmd){
  if(cmd==="dispose")return dispose();
  if(disposal||invalid)return cmd==="logout"?"outcome_unknown":"identity_lost";
  if(cmd==="logout"){
   if(!logout)logout=(async()=>{invalid=true;try{const r=await binding.logoutCurrent?.();return r?.native_logout_verified===true&&r.post_logout_read_denied===true?"logout_verified":"outcome_unknown";}catch{return "outcome_unknown";}})();
   return logout;
  }
  if(cmd!=="status"&&cmd!=="current_user")throw Error("Unknown proof command");
  try{const v=outcome(await binding.proof.status());if(v!=="authenticated"||cmd==="status")return v;
   return outcome(await binding.proof.compareVisibleIdentifier())==="authenticated"?"current_user_verified":"identity_lost";
  }catch(error){
   // The probe could not reach the DP (network failure, timeout, 502/5xx): nothing is concluded about the login. The
   // fixed "invalid" outcome is a retryable UPSTREAM_ERROR in the Rust gateway and never invalidates the lease.
   if(error?.code==="UPSTREAM_UNAVAILABLE")return "invalid";
   invalid=true;return "identity_lost";
  }
 }
 return Object.freeze({command,dispose});
}
