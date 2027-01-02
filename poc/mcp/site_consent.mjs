import {brand,addressWarning,siteReasons} from "./native_login_view.mjs";
import express from "express";
import {randomUUID} from "node:crypto";
import {canonicalSiteOrigin} from "./dp_target.mjs";
import {OPEN_FAILURE_CAUSES,TRANSIENT_OPEN_FAILURES,openFailureCause,openFailureMessage} from "./open_failure.mjs";

const path="/native-login/site-add";
const token=value=>typeof value==="string"&&/^[0-9a-f-]{36}$/u.test(value);
const hidden=(name,value)=>'<input type="hidden" name="'+name+'" value="'+value+'">';

export function createSiteConsent({origin,session,page,escape,validate,sites,prepare,registry,diagnose}){
 const router=express.Router();
 // The operator journal gets the step and a fixed cause word; the person gets the fixed sentence for that word (C30),
 // never error text, which can carry addresses and page content.
 const failed=(stage,error)=>{
  const cause=openFailureCause(error);
  if(typeof diagnose==="function")try{diagnose({kind:"site_open_failed",stage,cause});}catch{}
  return cause;
 };
 const unreachable=result=>result?.status==="SITE_UNAVAILABLE"&&OPEN_FAILURE_CAUSES.includes(result.cause);
 const retryLink=(siteId,scope)=>path+"?site_id="+siteId+(scope?"&workspace="+scope:"");
 const linkPage=(res,body,status=200)=>page(res,brand+body,status,false,true);
 const warning=()=>'<p>'+addressWarning.replace("REACH_HOST",escape(new URL(origin).host))+'</p>';
 const couldNotOpen=(res,cause,again)=>{
  const transient=TRANSIENT_OPEN_FAILURES.includes(cause);
  let detail=escape(openFailureMessage(cause));
  if(cause==="address_refused")detail+=" Check the registered address.";
  if(again&&transient)detail=detail.replace(/(; try|\. Try) again shortly\.$/u,"")+'. <a href="'+escape(again)+'">Try again</a>.';
  return linkPage(res,"<h1>Site could not be opened</h1><p>"+detail+"</p>"+warning(),transient?503:400);
 };
 const drafts=new Map(),validating=new Set();
 function current(req,res){
  const member=session(req);
  if(!member)linkPage(res,'<h1>Member sign-in required</h1><p><a href="/native-login/member/">Sign in</a>, then reopen the site request.</p>'+warning(),401);
  return member;
 }
 // Registered sites: the link an assistant hands over opens the target site's sign-in itself. The member console
 // cookie is SameSite=Strict, so a link followed from another site arrives without it. One same-site hop (meta
 // refresh) lets the browser send the cookie. A member who is really signed out signs in once and returns to this
 // link, never to the management page. Nothing is prepared before the member is authenticated.
 function direct(req,res){
  const key=token(req.query.site_id)?"site_id":token(req.query.request)?"request":null;
  if(!key){res.sendStatus(404);return null;}
  const scope=req.query.workspace;
  if(scope!==undefined&&(key!=="site_id"||!token(scope))){res.sendStatus(404);return null;}
  const owner=session(req);
  if(owner)return {owner,key,value:req.query[key],scope};
  const target=path+"?"+key+"="+req.query[key]+(scope?"&workspace="+scope:"");
  if(req.query.b!=="1")linkPage(res,'<meta http-equiv="refresh" content="0;url='+escape(target)+'&amp;b=1">'+
   '<h1>Opening the sign-in</h1><p><a href="'+escape(target)+'&amp;b=1">Continue</a></p>');
  else linkPage(res,'<h1>Sign in to continue</h1><p>Sign in with your own member name and invitation code.</p>'+
   '<form method="post" action="/native-login/member/session">'+hidden("next",escape(target))+
   '<label>Member <input name="member" autocomplete="username" required></label> '+
   '<label>Invitation code <input name="code" type="password" autocomplete="off" required></label> <button>Sign in</button></form>'+
   "<p>Use your own invitation code here. Never enter the target site's password on this page.</p>");
  return null;
 }
 const refusalReasons=new Set(["AUTH_REQUIRED","LIMIT_EXCEEDED","OUTCOME_UNKNOWN","SITE_BUSY","SITE_UNAVAILABLE","VIEWER_UNAVAILABLE"]);
 const unavailable=(res,reason)=>linkPage(res,"<h1>Site unavailable</h1><p>"+siteReasons[reason]+" ("+reason+")</p><p>Start the sign-in again from Applications in Reach, or ask your AI client for a new link.</p>"+warning(),409);
 const ready=(res,site)=>linkPage(res,"<h1>"+escape(site.alias)+" is already signed in</h1><p>"+escape(site.origin)+
  "</p><p>Your assistant can continue now. You can close this tab.</p>");
 async function openTicket(req,res,owner,request,scope,directSite){
  const showCurrent=async id=>{
   if(session(req)?.key!==owner.key)return res.sendStatus(401);
   const again=await sites.activate(owner.member,id,scope,{viewer:true});
   if(session(req)?.key!==owner.key)return res.sendStatus(401);
   const known=again?.login_url;
   if(known&&!new URL(known).searchParams.has("request"))return res.redirect(303,known);
   const record=registry.select(owner.member,id).site;
   if(record?.site_id===id&&again?.auth_state==="ready"&&again.control!=="human")return ready(res,record);
   if(unreachable(again))return couldNotOpen(res,again.cause,retryLink(id,scope));
   return unavailable(res,refusalReasons.has(again?.status)?again.status:"VIEWER_UNAVAILABLE");
  };
  if(!token(request))return res.sendStatus(404);
  const saved=sites.ticket(owner.member,request);
  if(!saved)return directSite?showCurrent(directSite):res.sendStatus(404);
  let stage="prepare";
  try{
   const profile=await registry.prepare(saved);
   if(session(req)?.key!==owner.key)return res.sendStatus(401);
   stage="begin";
   let viewerUrl,viewerSignal;
   const site=sites.begin(owner.member,request,profile,options=>prepare({
    ...options,owner:owner.member,onViewer:(url,signal)=>{viewerUrl=url;viewerSignal=signal;options.onViewer?.(url,signal);}
   }));
   if(!site){
    // Another direct request consumed the ticket while this one was preparing the profile.
    return showCurrent(saved.site_id);
   }
   stage="binding";
   const aborted=Promise.withResolvers();
   const cancelWait=()=>aborted.resolve(null);
   const bounded=promise=>site.signal?.aborted?null:Promise.race([promise,aborted.promise]);
   site.signal?.addEventListener("abort",cancelWait,{once:true});
   try{
    const binding=await bounded(site.binding);
    if(session(req)?.key!==owner.key){
     void site.cancel();
     return res.sendStatus(401);
    }
    stage="restoration";
    const restored=await bounded(site.restoration);
    if(session(req)?.key!==owner.key)return res.sendStatus(401);
    if(restored===true)return ready(res,saved);
    if(!binding||!viewerUrl||viewerSignal?.aborted){
     void site.cancel();
     return unavailable(res,"VIEWER_UNAVAILABLE");
    }
    return res.redirect(303,viewerUrl);
   }finally{site.signal?.removeEventListener("abort",cancelWait);}
  }catch(error){return couldNotOpen(res,failed(stage,error),directSite?retryLink(directSite,scope):null);}
 }
 async function openSite(req,res,owner,siteId,scope){
  const site=registry.select(owner.member,siteId).site;
  if(site?.site_id!==siteId)return res.sendStatus(404);
  const activated=await sites.activate(owner.member,siteId,scope,{viewer:true});
  if(session(req)?.key!==owner.key)return res.sendStatus(401);
  // A hand-over keeps the site signed in but gives the person the browser: show them the viewer, not "already signed in".
  if(activated?.auth_state==="ready"&&activated.control!=="human")return ready(res,site);
  // C30: a saved sign-in whose site did not answer gets the same plain sentence as a sign-in that could not open.
  if(unreachable(activated))return couldNotOpen(res,activated.cause,retryLink(siteId,scope));
  if(!activated?.login_url)return unavailable(res,refusalReasons.has(activated?.status)?activated.status:
   activated?.status==="OK"?"VIEWER_UNAVAILABLE":"CONNECT_VIA_ASSISTANT");
  const request=new URL(activated.login_url).searchParams.get("request");
  return request?openTicket(req,res,owner,request,scope,siteId):res.redirect(303,activated.login_url);
 }
 router.get("/",async(req,res)=>{
  if(registry){
   const step=direct(req,res);
   if(!step)return;
   return step.key==="site_id"?openSite(req,res,step.owner,step.value,step.scope):openTicket(req,res,step.owner,step.value);
  }
  const owner=current(req,res);
  if(!owner)return;
  const request=req.query.request;
  if(!token(request)||!sites.has(owner.member,request))return res.sendStatus(404);
  return page(res,'<h1>Add a site</h1><form method="post" action="'+path+'">'+hidden("request",request)+
   '<label>App HTTPS origin <input name="app" type="url" maxlength="300" required></label>'+
   '<button name="action" value="review">Review site</button>'+
   '<button name="action" value="decline" formnovalidate>Decline</button></form>');
 });
 router.use((req,res,next)=>{
  if(req.method!=="POST")return next();
  return req.get("origin")===origin?next():res.sendStatus(403);
 });
 router.post("/",express.urlencoded({extended:false,limit:"10kb",parameterLimit:5}),async(req,res)=>{
  const owner=current(req,res);
  if(!owner)return;
  const body=req.body??{};
  // Pages rendered before the direct link existed still post here; they open the same way.
  if(registry){
   if(Object.keys(body).length!==2)return res.sendStatus(400);
   if(body.action==="activate"&&token(body.site_id))return openSite(req,res,{member:owner.member,key:owner.key},body.site_id);
   if(body.action==="open"&&token(body.request))return openTicket(req,res,{member:owner.member,key:owner.key},body.request);
   return res.sendStatus(400);
  }
  if(body.action==="start"&&Object.keys(body).length===1){
   const result=sites.start(owner.member);
   if(result?.status!=="OK")return page(res,"<h1>Site unavailable</h1><p>Check your active connections and site capacity.</p>",409);
   return res.redirect(303,result.url);
  }
  const {request}=body;
  if(!token(request)||!sites.has(owner.member,request))return res.sendStatus(404);
  if(body.action==="decline"){
   if(drafts.get(owner.key)?.request===request)drafts.delete(owner.key);
   await sites.decline(owner.member,request);
   return page(res,'<h1>Site declined</h1><p><a href="/native-login/member/">Return to the member console</a></p>');
  }
  if(body.action==="review"&&Object.keys(body).length===3){
   let app;
   try{app=canonicalSiteOrigin(body.app);}
   catch{return page(res,'<h1>Invalid site</h1><p><a href="'+path+'?request='+request+'">Edit site</a></p>',400);}
   for(const [key,draft] of drafts)if(!sites.has(draft.member,draft.request))drafts.delete(key);
   if(drafts.size>=256&&!drafts.has(owner.key))return res.sendStatus(429);
   const id=randomUUID();
   drafts.set(owner.key,{id,request,app,member:owner.member});
   const appLabel=escape(app);
   return page(res,'<h1>Confirm site</h1><p>'+appLabel+'</p><form method="post" action="'+path+'">'+
    hidden("request",request)+hidden("draft",id)+'<button name="action" value="confirm">Confirm and open sign-in</button>'+
    '<button name="action" value="decline">Decline</button></form>');
  }
  const draft=drafts.get(owner.key);
  if(body.action!=="confirm"||Object.keys(body).length!==3||!draft||draft.id!==body.draft||draft.request!==request)return res.sendStatus(409);
  if(validating.has(owner.member))return res.sendStatus(429);
  drafts.delete(owner.key);
  validating.add(owner.member);
  let stage="validate";
  try{
   const profile=await validate(draft.app);
   if(session(req)?.key!==owner.key)return res.sendStatus(401);
   stage="begin";
   let viewerUrl;
   const site=sites.begin(owner.member,request,profile,options=>prepare({
    ...options,owner:owner.member,onViewer:url=>{viewerUrl=url;}
   }));
   if(!site)return res.sendStatus(404);
   stage="binding";
   if(!await site.binding||!viewerUrl||session(req)?.key!==owner.key){
    await site.cancel();
    return res.sendStatus(401);
   }
   return res.redirect(303,viewerUrl);
  }catch(error){
   failed(stage,error);
   return page(res,'<h1>Site could not be opened</h1><p>Check the app origin, certificate and service policy.</p>'+
    '<p><a href="'+path+'?request='+request+'">Review site again</a></p>',400);
  }finally{validating.delete(owner.member);}
 });
 router.use((_error,_req,res,_next)=>res.sendStatus(400));
 return router;
}
