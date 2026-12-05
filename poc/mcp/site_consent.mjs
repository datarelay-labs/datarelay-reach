import express from "express";
import {randomUUID} from "node:crypto";
import {parseSiteConsent,validateSiteConsent} from "./dp_target.mjs";

const path="/native-login/site-add";
const token=value=>typeof value==="string"&&/^[0-9a-f-]{36}$/u.test(value);
const hidden=(name,value)=>'<input type="hidden" name="'+name+'" value="'+value+'">';

export function createSiteConsent({origin,session,page,escape,validate,sites,prepare}){
 const router=express.Router();
 const drafts=new Map(),validating=new Set();
 function current(req,res){
  const member=session(req);
  if(!member)page(res,'<h1>Member sign-in required</h1><p><a href="/native-login/member/">Sign in</a>, then reopen the site request.</p>',401);
  return member;
 }
 router.get("/",(req,res)=>{
  const owner=current(req,res);
  if(!owner)return;
  const request=req.query.request;
  if(!token(request)||!sites.has(owner.member,request))return res.sendStatus(404);
  return page(res,'<h1>Add a site</h1><form method="post" action="'+path+'">'+hidden("request",request)+
   '<label>App HTTPS origin <input name="app" type="url" maxlength="300" required></label>'+
   '<p><label>Additional HTTPS origins, one per line <textarea name="additional" maxlength="2500"></textarea></label></p>'+
   '<p>Additional origins are for sign-in by default. Add a space and <code>resource</code> after an origin if the app needs it after hand-back.</p>'+
   '<button name="action" value="review">Review destinations</button>'+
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
  if(body.action==="review"&&Object.keys(body).length===4){
   let entries;
   try{entries=parseSiteConsent(body.app,body.additional);}
   catch{return page(res,'<h1>Invalid destinations</h1><p><a href="'+path+'?request='+request+'">Edit destinations</a></p>',400);}
   for(const [key,draft] of drafts)if(!sites.has(draft.member,draft.request))drafts.delete(key);
   if(drafts.size>=256&&!drafts.has(owner.key))return res.sendStatus(429);
   const id=randomUUID();
   drafts.set(owner.key,{id,request,entries,member:owner.member});
   const list=entries.map(({origin,role})=>"<li>"+escape(origin)+" ("+role+")</li>").join("");
   return page(res,'<h1>Confirm site destinations</h1><ul>'+list+'</ul><form method="post" action="'+path+'">'+
    hidden("request",request)+hidden("draft",id)+'<button name="action" value="confirm">Confirm and open sign-in</button>'+
    '<button name="action" value="decline">Decline</button></form>');
  }
  const draft=drafts.get(owner.key);
  if(body.action!=="confirm"||Object.keys(body).length!==3||!draft||draft.id!==body.draft||draft.request!==request)return res.sendStatus(409);
  if(validating.has(owner.member))return res.sendStatus(429);
  drafts.delete(owner.key);
  validating.add(owner.member);
  try{
   const profile=await validateSiteConsent(draft.entries,validate);
   if(session(req)?.key!==owner.key)return res.sendStatus(401);
   let viewerUrl;
   const site=sites.begin(owner.member,request,profile,options=>prepare({
    ...options,owner:owner.member,onViewer:url=>{viewerUrl=url;}
   }));
   if(!site)return res.sendStatus(404);
   if(!await site.binding||!viewerUrl||session(req)?.key!==owner.key){
    await site.cancel();
    return res.sendStatus(401);
   }
   return res.redirect(303,viewerUrl);
  }catch{
   return page(res,'<h1>Site could not be opened</h1><p>Check the destinations, certificates and service policy.</p>'+
    '<p><a href="'+path+'?request='+request+'">Review destinations again</a></p>',400);
  }finally{validating.delete(owner.member);}
 });
 router.use((_error,_req,res,_next)=>res.sendStatus(400));
 return router;
}
