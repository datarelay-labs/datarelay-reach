// Observe only fixed native read operations after the human performs logout.
// A changing browser document is transient; do not submit or replay logout.
export async function verifyNativeLogout(proof,{attempts=3,pause=()=>new Promise(r=>setTimeout(r,750))}={}) {
  let observed=false;
  let last="STATUS_UNAVAILABLE";
  for(let i=0;i<attempts;i++){
    try {
      const state=await proof.status();
      if(state.authenticated===true) {observed=false;last="STILL_AUTHENTICATED";}
      else if(state.authenticated===false){
        observed=true;
        const denial=await proof.verifyLoggedOutDenial();
        if(denial.denied===true)return {native_logout_verified:true,post_logout_read_denied:true,logout_check:"PASS"};
        return {native_logout_verified:true,post_logout_read_denied:false,logout_check:"PROTECTED_READ_NOT_DENIED"};
      }else last="STATUS_UNAVAILABLE";
    }catch{
      last=observed?"DENIAL_CHECK_UNAVAILABLE":"STATUS_UNAVAILABLE";
    }
    if(i+1<attempts)await pause();
  }
  return {native_logout_verified:observed,post_logout_read_denied:false,logout_check:last};
}
