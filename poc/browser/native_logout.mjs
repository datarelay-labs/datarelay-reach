// Fixed current-session native logout; no all-session option or credential access.
import {settings} from "./target_settings.mjs";
export async function requestCurrentSessionLogout(page,target,proof){
 const origin=settings(target).origin;
 if(new URL(page.url()).origin!==origin)return "ORIGIN_MISMATCH";
 const state=await proof.status();
 if(state.authenticated===false)return "ALREADY_ANONYMOUS";
 if(state.authenticated!==true)return "AUTH_STATE_UNAVAILABLE";
 return page.evaluate(browserLogout,origin);
}
export async function browserLogout(expected){
   if(location.origin!==expected)return "ORIGIN_MISMATCH";
   const ctl=new AbortController();
   const timer=setTimeout(()=>ctl.abort(),8000);
   try{
     const r=await fetch("/api/auth/logout",{method:"POST",credentials:"same-origin",
       redirect:"error",cache:"no-store",headers:{"Content-Type":"application/json"},
       body:JSON.stringify({Module:"User",Activity:"Logout",Data:null}),signal:ctl.signal});
     await r.body?.cancel();
     return r.ok?"HTTP_SUCCESS":r.status===401||r.status===403?"HTTP_DENIED":"HTTP_ERROR";
   }finally{clearTimeout(timer);}
}
