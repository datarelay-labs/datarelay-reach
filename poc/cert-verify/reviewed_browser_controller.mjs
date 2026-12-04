import {reviewedBrowserReads} from "../browser/reviewed_browser_reads.mjs";
import {allowPlaywrightRequest,reviewedInitializationRead} from "../browser/playwright_policy.mjs";
import {classifyRequest} from "../browser/effect_gate.mjs";
import {browserReviewPath,createBrowserReviewChannel} from "../mcp/browser_review_channel.mjs";

export function createReviewedController({origin,authorizeOwner,onDiagnostic,reviewedReads,rawReviewedReads}){
 const review=createBrowserReviewChannel({origin,authorizeOwner});
 // A native path may itself carry member data or a temporary login identifier.
 const refused=new Set();
 const guardedAllow=request=>{
   const allowed=allowPlaywrightRequest(request);
   if(allowed===true||typeof onDiagnostic!=="function")return allowed;
   try{
     const mode=["HUMAN","HUMAN_AUTHENTICATED","HUMAN_VERIFIED","VERIFYING","AI","CLEANUP","CLOSED"].includes(request.mode)?request.mode:"UNKNOWN";
     const category=classifyRequest(request);
     const key=mode+" "+category;
     if(!refused.has(key)){
       refused.add(key);
       onDiagnostic({kind:"native_policy",reason:"denied",mode,category});
     }
   }catch{}
   return allowed;
 };
 return {review,browserReviewPath,contracts:rawReviewedReads===undefined?reviewedReads:reviewedBrowserReads(rawReviewedReads),guardedAllow,reviewedInitializationRead};
}
