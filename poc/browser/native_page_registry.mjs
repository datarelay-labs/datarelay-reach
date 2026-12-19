import {randomUUID} from "node:crypto";
import {createExactOriginMatcher} from "./same_site.mjs";

// Native Pages are never reused for another handle, including after a crash.
export function createNativePageRegistry(context,appOrigin,siteMatcher=createExactOriginMatcher(appOrigin)){
 const pages=new Map(),known=new WeakSet(),listeners=new Set();
 const notify=(entry,removed=false)=>{for(const listener of listeners)listener(entry,removed);};
 function register(page){
   if(known.has(page)||page.isClosed())return;
   known.add(page);
   const entry={id:randomUUID(),page,opener:null,origin:null,visitedExternal:false,visitedApproved:false};
   pages.set(entry.id,entry);
   function commit(){
     let origin;
     const url=page.url();
     try{origin=new URL(url).origin;}catch{}
     entry.origin=origin==="null"?null:origin??null;
     if(siteMatcher.contains(url))entry.visitedApproved=true;
     else if(entry.origin)entry.visitedExternal=true;
     notify(entry);
   }
   function remove(){
     if(!pages.delete(entry.id))return;
     page.off("framenavigated",navigate);
     page.off("popup",popup);
     page.off("close",remove);
     page.off("crash",remove);
     notify(entry,true);
   }
   const navigate=frame=>{if(frame===page.mainFrame())commit();};
   const associate=parent=>{if(parent)entry.opener=parent.id;};
   const popup=child=>{
     register(child);
     const opened=find(child);
     if(opened)opened.opener=entry.id;
   };
   page.on("framenavigated",navigate);
   page.on("popup",popup);
   page.once("close",remove);
   page.once("crash",remove);
   void page.opener().then(opener=>associate(find(opener))).catch(()=>{});
   commit();
 }
 const find=page=>[...pages.values()].find(entry=>entry.page===page);
 context.on("page",register);
 context.pages().forEach(register);
 const app=()=>[...pages.values()].filter(entry=>!entry.page.isClosed()&&siteMatcher.contains(entry.page.url()));
 return Object.freeze({find,app,get:id=>pages.get(id),list:()=>[...pages.values()],
   subscribe:listener=>{listeners.add(listener);return ()=>listeners.delete(listener);}});
}
