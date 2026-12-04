// One read-only initialization recovery per binding, before any AI action.
// A failed read is evidence to retry the document, not authorization to replay a request.
import {protectedBrowserView} from "./playwright_protected_view.mjs";

export function createInitializationRecovery({origin,approvedDocument,reviewedRead}){
 let candidate=null,consumed=false,documentRevision=0;
 function denied(request,mode,document){
  if(consumed||!["HUMAN_AUTHENTICATED","HUMAN_VERIFIED"].includes(mode)||
     request.nativeEffect!==undefined||request.fetchSite!=="same-origin"||
     request.fetchDest!=="empty"||!["GET","HEAD","POST"].includes(request.method))return;
  try{
   const url=new URL(document);
   if(url.origin===origin&&!url.username&&!url.password&&!url.hash&&
      request.url.origin===origin&&approvedDocument(url)&&reviewedRead(request)===true)
     candidate=url.href;
  }catch{}
 }
 async function recover(page,stillVerifying){
  if(consumed)return "SKIPPED";
  consumed=true;
  const target=candidate,revision=documentRevision;candidate=null;
  if(!target||!stillVerifying()||page.url()!==target)return "SKIPPED";
  try{
   const until=performance.now()+4000;
   let timer;
   const protectedView=await Promise.race([protectedBrowserView(page),
     new Promise(resolve=>{timer=setTimeout(()=>resolve(true),1000);})]).finally(()=>clearTimeout(timer));
   if(protectedView||!stillVerifying()||page.url()!==target||revision!==documentRevision)return "SKIPPED";
   // Explicit GET navigation, never reload history (which can re-submit POST).
   const response=await page.goto(target,{waitUntil:"domcontentloaded",timeout:Math.max(1,Math.floor(until-performance.now()))});
   if(!stillVerifying()||page.url()!==target)return "DOCUMENT_CHANGED";
   return response?.ok()===true?"REFRESHED":"FAILED";
  }catch{return "FAILED";}
 }
 return Object.freeze({denied,recover,documentChanged:()=>{candidate=null;documentRevision++;},clear:()=>{candidate=null;consumed=true;documentRevision++;}});
}
