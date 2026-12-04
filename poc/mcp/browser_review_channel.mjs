import express from "express";
import {randomUUID} from "node:crypto";

export const browserReviewPath="/native-login/browser-review/";
const esc=text=>String(text).replace(/[&<>"']/gu,char=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]));

export function createBrowserReviewChannel({origin,authorizeOwner}){
 const entries=new Map();
 const router=express.Router();
 const current=async req=>entries.get(await authorizeOwner(req));
 const available=async req=>{
  const entry=await current(req);
  return !!entry&&entry.live()&&entry.binding.reviewAvailable?.()===true;
 };
 const unavailable=res=>res.status(404).type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><title>Browser review unavailable</title><h1>Browser review unavailable</h1><p>No review is available for your current connection. Return to the member console to check your connection.</p><p><a href="/native-login/member/">Return to member console</a></p>');
 const owns=(req,entry)=>async()=>await authorizeOwner(req)===entry.owner&&entry.live();
 const sameOrigin=(req,res,next)=>req.get("origin")===origin?next():res.sendStatus(403);
 router.use("/browser-review",(_req,res,next)=>{
  res.set({"Cache-Control":"no-store","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff",
   "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
  next();
 });
 router.get("/browser-review/",async(req,res)=>{
  const owner=await authorizeOwner(req);
  if(!owner)return res.sendStatus(404);
  const entry=entries.get(owner);
  if(!entry||!entry.live())return unavailable(res);
  const review=await entry.binding.reviewedBrowserReads();
  const upload=await entry.binding.reviewedUpload?.();
  const effect=await entry.binding.reviewedEffect?.();
  if(!entry.live()||await authorizeOwner(req)!==entry.owner)return res.sendStatus(404);
  if(!review||(!review.choices.length&&!review.active&&!upload&&!effect))return unavailable(res);
  const form='<form method="post" action="'+browserReviewPath+'">'+
   '<input type="hidden" name="binding" value="'+entry.id+'"><input type="hidden" name="generation" value="'+
   esc(review.generation)+'">';
  const options=review.choices.map(({id,pages,capture_frames=[],downloads=[],uploads=[]})=>"<li>"+form+'<button name="contract" value="'+esc(id)+'">Approve '+esc(id)+
   "</button> "+pages.map(esc).join(", ")+(capture_frames.length?" (Element capture in reviewed frames: "+capture_frames.map(esc).join(", ")+")":"")+(downloads.length?" (Reviewed downloads: "+downloads.map(file=>esc(file.path)+" → "+esc(file.name)+" ("+esc(file.mime_type)+", "+esc(file.max_bytes)+" bytes max)").join(", ")+")":"")+(uploads.length?" (File import requires separate file selection and confirmation: "+uploads.map(item=>esc(item.name)+" → "+esc(item.path)).join(", ")+")":"")+"</form></li>").join("");
  const approveGroup=review.choices.length>1?form+
   '<button name="contract" value="*">Approve all listed reads</button></form>':"";
  const active=review.active==="*"?"All listed reads are approved.":review.active?"Active contract "+esc(review.active)+".":"";
  const uploadFields=upload?'<input type="hidden" name="binding" value="'+esc(entry.id)+
   '"><input type="hidden" name="generation" value="'+esc(review.generation)+
   '"><input type="hidden" name="upload_id" value="'+esc(upload.id)+'">':"";
  const uploadPanel=upload?"<h2>Reviewed file import</h2><p>Target "+esc(entry.target)+esc(upload.path)+
   ". Expected file "+esc(upload.filename)+", maximum "+esc(upload.max_bytes)+" bytes.</p>"+
   (upload.state==="AWAITING_FILE"?'<form method="post" enctype="multipart/form-data" action="'+browserReviewPath+'upload/">'+
    uploadFields+'<label>Choose import file <input type="file" name="file" accept="application/json" required></label>'+
    '<button>Validate import file</button></form>':
    upload.state==="PENDING"?"<p>Import changes DP data. Selected file: "+esc(upload.file.name)+
     ", "+esc(upload.file.bytes)+" bytes. SHA-256: "+esc(upload.file.sha256)+"</p>"+
     '<form method="post" action="'+browserReviewPath+'upload-confirm/">'+uploadFields+
     '<button name="decision" value="APPROVE">Approve exact file import</button>'+
     '<button name="decision" value="DENY">Deny file import</button></form>':
     "<p>File import status: "+esc(upload.state)+". Return to your assistant.</p>"):"";
  const effectPanel=effect?"<h2>Reviewed DP change</h2><p>"+esc(effect.summary)+"</p><p>Target "+
   esc(entry.target)+esc(effect.path)+"; "+esc(effect.method)+"; impact "+esc(effect.impact)+
   "; control "+esc(effect.control)+"; SHA-256 "+esc(effect.body_sha256)+"</p>"+
   (effect.state==="PENDING"?'<form method="post" action="'+browserReviewPath+'effect-confirm/">'+
    '<input type="hidden" name="binding" value="'+esc(entry.id)+'"><input type="hidden" name="generation" value="'+esc(review.generation)+
    '"><input type="hidden" name="effect_id" value="'+esc(effect.id)+'"><button name="decision" value="APPROVE">Approve exact DP change</button>'+
    '<button name="decision" value="DENY">Deny DP change</button></form>':"<p>Status: "+esc(effect.state)+"</p>"):"";
  return res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><title>DP browser reads</title>'+
   "<h1>DP browser reads</h1><p>"+esc(entry.target)+"</p>"+
   (options?"<p>Choose the reviewed reads to allow for this connection.</p><ul>"+options+"</ul>"+approveGroup:
    "<p>No reviewed reads are available.</p>")+
   (active?"<p>"+active+"</p>"+form+'<button name="contract" value="">Revoke browser read approval</button></form>':"")+uploadPanel+effectPanel);
 });
 router.post("/browser-review/",(req,res,next)=>req.get("origin")===origin?next():res.sendStatus(403),
  express.urlencoded({extended:false,limit:"1kb",parameterLimit:3}),async(req,res)=>{
   const entry=await current(req);
   const {binding,contract,generation}=req.body??{};
   if(!entry||binding!==entry.id||!entry.live())return res.sendStatus(404);
   if(typeof contract!=="string"||typeof generation!=="string"||
      !await entry.binding.approveBrowserReads(contract||null,generation,async()=>await authorizeOwner(req)===entry.owner&&entry.live()))
    return res.sendStatus(403);
  return res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><title>DP browser reads</title>'+
    (contract?"<h1>Read contract approved</h1><p>Return to your assistant to use the approved pages.</p>":
     "<h1>Read approval revoked</h1>"));
  });
 router.post("/browser-review/upload/",sameOrigin,
  express.raw({type:"multipart/form-data",limit:"96kb"}),async(req,res)=>{
   const entry=await current(req);
   try{
    if(!entry||!entry.live()||!Buffer.isBuffer(req.body)||typeof entry.binding.selectReviewedUpload!=="function")return res.sendStatus(404);
    const fields=await new Response(req.body,{headers:{"content-type":req.get("content-type")}}).formData();
    if([...fields.keys()].length!==4||!["binding","generation","upload_id","file"].every(key=>fields.getAll(key).length===1))
      return res.sendStatus(400);
    const file=fields.get("file"),generation=fields.get("generation"),id=fields.get("upload_id");
    if(fields.get("binding")!==entry.id||typeof generation!=="string"||typeof id!=="string"||
       !file||typeof file.arrayBuffer!=="function"||file.size<1||file.size>65536)return res.sendStatus(403);
    const bytes=Buffer.from(await file.arrayBuffer());
    try{
     if(!await entry.binding.selectReviewedUpload(id,generation,file.name,bytes,owns(req,entry)))return res.sendStatus(403);
    }finally{bytes.fill(0);}
    return res.redirect(303,browserReviewPath);
   }catch{return res.sendStatus(400);}
   finally{if(Buffer.isBuffer(req.body))req.body.fill(0);}
  });
 router.post("/browser-review/upload-confirm/",sameOrigin,
  express.urlencoded({extended:false,limit:"1kb",parameterLimit:4}),async(req,res)=>{
   const entry=await current(req),{binding,generation,upload_id,decision}=req.body??{};
   if(!entry||!entry.live()||binding!==entry.id||typeof entry.binding.decideReviewedUpload!=="function")return res.sendStatus(404);
   if(typeof generation!=="string"||typeof upload_id!=="string"||!["APPROVE","DENY"].includes(decision)||
      !await entry.binding.decideReviewedUpload(upload_id,generation,decision,owns(req,entry)))return res.sendStatus(403);
   return res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><title>Reviewed file import</title>'+
    (decision==="APPROVE"?"<h1>File import approved</h1><p>Return to your assistant. No DP write has occurred yet.</p>":"<h1>File import denied</h1>"));
  });
 router.post("/browser-review/effect-confirm/",sameOrigin,
  express.urlencoded({extended:false,limit:"1kb",parameterLimit:4}),async(req,res)=>{
   const entry=await current(req),{binding,generation,effect_id,decision}=req.body??{};
   if(!entry||!entry.live()||binding!==entry.id||typeof entry.binding.decideReviewedEffect!=="function")return res.sendStatus(404);
   if(typeof generation!=="string"||typeof effect_id!=="string"||!["APPROVE","DENY"].includes(decision)||
      !await entry.binding.decideReviewedEffect(effect_id,generation,decision,owns(req,entry)))return res.sendStatus(403);
   return res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><title>Reviewed DP change</title>'+
    (decision==="APPROVE"?"<h1>DP change approved</h1><p>No DP write has occurred yet.</p>":"<h1>DP change denied</h1>"));
  });
 return Object.freeze({
  router,available,
  attach(owner,target,binding,stillCurrent){
   if(typeof binding?.reviewedBrowserReads!=="function"||typeof binding?.approveBrowserReads!=="function")return ()=>{};
   const entry={id:randomUUID(),owner,target,binding,live:()=>entries.get(owner)===entry&&stillCurrent()};
   entries.set(owner,entry);
   return ()=>{if(entries.get(owner)===entry)entries.delete(owner);};
  },
  close:()=>entries.clear()
 });
}
