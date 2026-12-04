// DP deployment authentication and logout hooks for either browser policy.
import {browserRead,createReadProof} from "./read_catalog.mjs";
import {browserLogout,requestCurrentSessionLogout} from "./native_logout.mjs";
import {verifyNativeLogout} from "./logout_proof.mjs";

export function createDpSessionAuth({page,origin,account,phase,binding,beforeLogout}){
  function fixedPage(allowed,functions){
    return {
      url:()=>page.url(),
      evaluate:(fn,args)=>{
        if(!allowed()||new URL(page.url()).origin!==origin||!functions.includes(fn))
          throw Error("Native Playwright proof unavailable");
        return page.evaluate(fn,args);
      }
    };
  }
  const createProof=options=>createReadProof(fixedPage(()=>["VERIFYING","AI"].includes(phase()),[browserRead]),origin,options);
  const humanProof=createReadProof(fixedPage(()=>phase()==="HUMAN",[browserRead]),origin);
  const sessionProof=createProof();
  const logoutPage=fixedPage(()=>phase()==="CLOSED"&&binding()!==null,[browserRead,browserLogout]);
  const logoutProof=createReadProof(logoutPage,origin);
  return {
    createProof,
    humanIdentity:()=>humanProof.identityBinding(account),
    identity:()=>sessionProof.identityBinding(account),
    status:async()=>{
      if((await sessionProof.status()).authenticated!==true)return {authenticated:false};
      const result=await sessionProof.identityBinding(account,binding());
      return result.authenticated===true&&result.identity_match===true&&result.current_user_read===true?
        {authenticated:true,current_user_read:true}:{authenticated:false};
    },
    logout:async()=>{
      const identity=await logoutProof.identityBinding(account,binding());
      if(identity.identity_match!==true||identity.current_user_read!==true)return {native_logout_verified:false,post_logout_read_denied:false};
      beforeLogout();
      await requestCurrentSessionLogout(logoutPage,origin,logoutProof);
      return verifyNativeLogout(logoutProof,{attempts:1});
    }
  };
}
