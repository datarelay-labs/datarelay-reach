import express from "express";
import {randomUUID} from "node:crypto";

export const browserReviewPath="/native-login/browser-review/";
const esc=text=>String(text).replace(/[&<>"']/gu,char=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]));

export function createBrowserReviewChannel({origin,authorizeOwner}){
 const entries=new Map();
 const router=express.Router();
 const current=async req=>entries.get(await authorizeOwner(req));
 router.use("/browser-review",(_req,res,next)=>{
  res.set({"Cache-Control":"no-store","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff",
   "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
  next();
 });
 router.get("/browser-review/",async(req,res)=>{
  const entry=await current(req);
  if(!entry||!entry.live())return res.sendStatus(404);
  const review=await entry.binding.reviewedBrowserReads();
  if(!review||!entry.live()||await authorizeOwner(req)!==entry.owner)return res.sendStatus(404);
  const form='<form method="post" action="'+browserReviewPath+'">'+
   '<input type="hidden" name="binding" value="'+entry.id+'"><input type="hidden" name="generation" value="'+
   esc(review.generation)+'">';
  const options=review.choices.map(({id,pages,capture_frames=[],downloads=[]})=>"<li>"+form+'<button name="contract" value="'+esc(id)+'">Approve '+esc(id)+
   "</button> "+pages.map(esc).join(", ")+(capture_frames.length?" (Element capture in reviewed frames: "+capture_frames.map(esc).join(", ")+")":"")+(downloads.length?" (Reviewed downloads: "+downloads.map(file=>esc(file.path)+" → "+esc(file.name)+" ("+esc(file.mime_type)+", "+esc(file.max_bytes)+" bytes max)").join(", ")+")":"")+"</form></li>").join("");
  const approveGroup=review.choices.length>1?form+
   '<button name="contract" value="*">Approve all listed reads</button></form>':"";
  const active=review.active==="*"?"All listed reads are approved.":review.active?"Active contract "+esc(review.active)+".":"";
  return res.type("html").send('<!doctype html><html lang="en"><meta charset="utf-8"><title>DP browser reads</title>'+
   "<h1>DP browser reads</h1><p>"+esc(entry.target)+"</p>"+
   (options?"<p>Choose the reviewed reads to allow for this connection.</p><ul>"+options+"</ul>"+approveGroup:
    "<p>No reviewed reads are available.</p>")+
   (active?"<p>"+active+"</p>"+form+'<button name="contract" value="">Revoke browser read approval</button></form>':""));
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
 return Object.freeze({
  router,
  attach(owner,target,binding,stillCurrent){
   if(typeof binding?.reviewedBrowserReads!=="function"||typeof binding?.approveBrowserReads!=="function")return ()=>{};
   const entry={id:randomUUID(),owner,target,binding,live:()=>entries.get(owner)===entry&&stillCurrent()};
   entries.set(owner,entry);
   return ()=>{if(entries.get(owner)===entry)entries.delete(owner);};
  },
  close:()=>entries.clear()
 });
}
