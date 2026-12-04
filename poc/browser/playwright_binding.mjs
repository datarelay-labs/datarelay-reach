// Trusted composition of the browser allocator with optional product modules.
import {openBrowserBinding} from "./browser_binding.mjs";

export async function openPlaywrightBinding({generic=false,policyProfile="reviewed",reviewedReads=[],initializationRead=()=>false,allowRequest,...options}){
 if(typeof initializationRead!=="function")throw Error("Trusted Playwright allocator configuration required");
 const requestPolicy=allowRequest??(policyProfile==="universal"?()=>true:undefined);
 const createSessionAuth=generic&&policyProfile==="universal"?undefined:(await import("./dp_session_auth.mjs")).createDpSessionAuth;
 const createReviewedBinding=policyProfile==="reviewed"?(await import("./reviewed_binding.mjs")).createReviewedBinding:undefined;
 return openBrowserBinding({...options,generic,policyProfile,allowRequest:requestPolicy,createSessionAuth,createReviewedBinding,
   reviewedOptions:{reviewedReads,initializationRead}});
}
