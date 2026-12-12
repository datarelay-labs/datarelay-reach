import express from "express";
import {randomUUID} from "node:crypto";
import {canonicalSiteOrigin} from "./dp_target.mjs";
import {openFailureCause} from "./open_failure.mjs";

const path="/native-login/site-add";
const token=value=>typeof value==="string"&&/^[0-9a-f-]{36}$/u.test(value);
const hidden=(name,value)=>'<input type="hidden" name="'+name+'" value="'+value+'">';

export function createSiteConsent({origin,session,page,escape,validate,sites,prepare,registry,diagnose}){
 const router=express.Router();
 // The page never says why a site could not be opened; the operator journal gets the step and a fixed cause word.
 const failed=(stage,error)=>{if(typeof diagnose==="function")try{diagnose({kind:"site_open_failed",stage,cause:openFailureCause(error)});}catch{}};
 const drafts=new Map(),validating=new Set();
 function current(req,res){
  const member=session(req);
  if(!member)page(res,'<h1>Member sign-in required</h1><p><a href="/native-login/member/">Sign in</a>, then reopen the site request.</p>',401);
  return member;
 }
 // Registered sites: the link an assistant hands over opens the target site's sign-in itself. The member console
 // cookie is SameSite=Strict, so a link followed from another site arrives without it. One same-site hop (meta
 // refresh) lets the browser send the cookie. A member who is really signed out signs in once and returns to this
 // link, never to the management page. Nothing is prepared before the member is authenticated.
 function direct(req,res){
  const key=token(req.query.site_id)?"site_id":token(req.query.request)?"request":null;
  if(!key){res.sendStatus(404);return null;}
  const owner=session(req);
  if(owner)return {owner,key,value:req.query[key]};
  const target=path+"?"+key+"="+req.query[key];
  if(req.query.b!=="1")page(res,'<meta http-equiv="refresh" content="0;url='+target+'&amp;b=1">'+
   '<h1>Opening the sign-in</h1><p><a href="'+target+'&amp;b=1">Continue</a></p>');
  else page(res,'<h1>Sign in to continue</h1><p>Sign in with your own member name and invitation code.</p>'+
   '<form method="post" action="/native-login/member/session">'+hidden("next",target)+
   '<label>Member <input name="member" autocomplete="username" required></label> '+
   '<label>Invitation code <input name="code" type="password" autocomplete="off" required></label> <button>Sign in</button></form>'+
   "<p>Use your own invitation code here. Never enter the target site's password on this page.</p>");
  return null;
 }
 const ready=(res,site)=>page(res,"<h1>"+escape(site.alias)+" is already signed in</h1><p>"+escape(site.origin)+
  "</p><p>Your assistant can continue now. You can close this tab.</p>");
 async function openTicket(req,res,owner,request){
  if(!token(request)||!sites.has(owner.member,request))return res.sendStatus(404);
  const saved=sites.ticket(owner.member,request);
  if(!saved)return res.sendStatus(404);
  let stage="prepare";
  try{
   const profile=await registry.prepare(saved);
   if(session(req)?.key!==owner.key)return res.sendStatus(401);
   stage="begin";
   let viewerUrl;
   const site=sites.begin(owner.member,request,profile,options=>prepare({
    ...options,owner:owner.member,onViewer:url=>{viewerUrl=url;sites.viewer(owner.member,saved.site_id,url);}
   }));
   if(!site){
    // A second tab or a double click: the first request already opened this sign-in, so show that viewer.
    const again=await sites.activate(owner.member,saved.site_id);
    const known=again?.login_url;
    if(known&&!new URL(known).searchParams.get("request")&&session(req)?.key===owner.key)return res.redirect(303,known);
    return res.sendStatus(404);
   }
   stage="binding";
   if(!await site.binding||!viewerUrl||session(req)?.key!==owner.key){
    await site.cancel();
    return res.sendStatus(401);
   }
   stage="restoration";
   if((await site.restoration)===true)return ready(res,saved);
   return res.redirect(303,viewerUrl);
  }catch(error){failed(stage,error);return page(res,"<h1>Site could not be opened</h1><p>Check the HTTPS origin and certificate.</p>",400);}
 }
 async function openSite(req,res,owner,siteId){
  const site=registry.select(owner.member,siteId).site;
  if(site?.site_id!==siteId)return res.sendStatus(404);
  const activated=await sites.activate(owner.member,siteId);
  if(session(req)?.key!==owner.key)return res.sendStatus(401);
  // A hand-over keeps the site signed in but gives the person the browser: show them the viewer, not "already signed in".
  if(activated?.auth_state==="ready"&&activated.control!=="human")return ready(res,site);
  if(!activated?.login_url)return page(res,"<h1>Site unavailable</h1><p>"+escape(activated?.status??"CONNECT_VIA_ASSISTANT")+"</p>",409);
  const request=new URL(activated.login_url).searchParams.get("request");
  return request?openTicket(req,res,owner,request):res.redirect(303,activated.login_url);
 }
 router.get("/",async(req,res)=>{
  if(registry){
   const step=direct(req,res);
   if(!step)return;
   return step.key==="site_id"?openSite(req,res,step.owner,step.value):openTicket(req,res,step.owner,step.value);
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
