import {credentialSelector} from "./page_extract.mjs";

const frames="iframe, frame";
export const credentialFields=credentialSelector;

export const isolationUnavailable=()=>({status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});

function outsideControls(fields,selector){
 const credentials=new Set(fields);
 const forms=new Set(fields.map(field=>field.form).filter(Boolean));
 const controls='a[href], area[href], button, input:not([type=hidden]), select, textarea, summary, '+
   '[contenteditable]:not([contenteditable=false]), [role~=button], [role~=link], [role~=tab], [role~=menuitem], '+
   '[role~=menuitemcheckbox], [role~=menuitemradio], [role~=treeitem], [role~=checkbox], [role~=radio], '+
   '[role~=combobox], [role~=listbox], [role~=option], [role~=textbox], [role~=searchbox], [role~=switch], '+
   '[role~=slider], [role~=spinbutton]';
 function excluded(node){
   for(let current=node;current;current=current.parentElement??current.getRootNode().host){
     if(credentials.has(current)||current.matches(selector)||forms.has(current)||forms.has(current.form))return true;
   }
   return false;
 }
 function find(root){
   let count=0;
   for(const node of root.querySelectorAll("*")){
     if(node.matches(controls)&&!excluded(node)&&
        (node.checkVisibility?.({visibilityProperty:true})??
         (node.getClientRects().length>0&&getComputedStyle(node).visibility==="visible")))count++;
     if(node.shadowRoot)count+=find(node.shadowRoot);
   }
   return count;
 }
 return find(document);
}

const frameVersions=new WeakMap();

export function frameVersion(page,frame){
 let versions=frameVersions.get(page);
 if(!versions){
   versions=new WeakMap();
   frameVersions.set(page,versions);
   const changed=frame=>{
     if(!frame)return;
     versions.set(frame,(versions.get(frame)??0)+1);
     for(const child of frame.childFrames?.()??[])changed(child);
   };
   for(const event of ["frameattached","framenavigated","framedetached"])page.on?.(event,changed);
 }
 return versions.get(frame)??0;
}

const sameFrames=(left,right)=>left.length===right.length&&left.every((frame,index)=>frame===right[index]);

function enumerate(page,main){
 const topology=new Map();
 function visit(frame,path){
   const children=page.frames?[...frame.childFrames()]:[];
   topology.set(frame,{frame,path,children,version:frameVersion(page,frame)});
   for(const [index,child] of children.entries())visit(child,[...path,index]);
 }
 visit(main,[]);
 return topology;
}

function scanMatches(page,main,entries){
 const current=enumerate(page,main);
 const live=page.frames?.();
 return current.size===entries.length&&(!live||live.length===current.size&&live.every(frame=>current.has(frame)))&&
   entries.every(({frame,children,version})=>{
     const entry=current.get(frame);
     return entry?.version===version&&sameFrames(entry.children,children);
   });
}

async function scanUniversal(page,main,deadline){
 const cache=new Map();
 for(let attempt=0;attempt<12&&performance.now()<deadline;attempt++){
   const topology=enumerate(page,main);
   for(const frame of cache.keys())if(!topology.has(frame))cache.delete(frame);
   const pending=[...topology.values()].filter(({frame,children,version})=>{
     const previous=cache.get(frame);
     return previous?.version!==version||!sameFrames(previous.children,children);
   });
   for(let start=0;start<pending.length&&performance.now()<deadline;start+=16){
     await Promise.all(pending.slice(start,start+16).map(async entry=>{
       const {frame,children,version}=entry;
       cache.delete(frame);
       if(frame.isDetached?.()||frameVersion(page,frame)!==version)return;
       try{
         const document=frame===main?page:frame;
         const locator=document.locator(credentialFields);
         const [count,owners]=await Promise.all([locator.count(),page.frames?document.locator(frames).count():0]);
         if(owners===children.length&&frameVersion(page,frame)===version)
           cache.set(frame,{...entry,locator,count});
       }catch{
         // A detached frame drops out of the next enumeration. A live
         // unreadable frame must be retried and prevents a successful scan.
       }
     }));
   }
   const final=enumerate(page,main);
   const entries=[...final.values()].flatMap(entry=>{
     const proof=cache.get(entry.frame);
     return proof?.version===entry.version&&sameFrames(proof.children,entry.children)?
       [{...proof,path:entry.path}]:[];
   });
   if(entries.length===final.size&&scanMatches(page,main,entries))return entries;
   if(attempt<11&&performance.now()<deadline)await new Promise(resolve=>setTimeout(resolve,25));
 }
}

async function scanReviewed(page,main){
 const topology=[];
 function visit(frame,path){
   const children=page.frames?frame.childFrames():[];
   topology.push({frame,path,children});
   for(const [index,child] of children.entries())visit(child,[...path,index]);
 }
 visit(main,[]);
 const scanned=[];
 for(let start=0;start<topology.length;start+=16){
   scanned.push(...await Promise.all(topology.slice(start,start+16).map(async({frame,path,children})=>{
     const document=path.length?frame:page;
     const locator=document.locator(credentialFields);
     const [count,owners]=await Promise.all([locator.count(),page.frames?document.locator(frames).count():0]);
     if(owners!==children.length)throw new Error("Frame enumeration changed");
     return {frame,path,locator,count};
   })));
 }
 if(page.frames&&(page.frames().length!==scanned.length||topology.some(({frame,children})=>
   !sameFrames(children,frame.childFrames()))))throw new Error("Frame enumeration changed");
 return scanned;
}

export async function protectedBrowserView(page,options){
 // Initialization recovery retains its existing conservative reload guard.
 if(!options)return Boolean(await page.locator("iframe, frame, frameset, "+credentialFields).count());
 if(!options.universal)return scanProtectedView(page,options);
 const deadline=performance.now()+8000;
 let timer;
 try{
   return await Promise.race([scanProtectedView(page,options,deadline),new Promise(resolve=>{
     timer=setTimeout(()=>resolve({denial:isolationUnavailable()}),8000);
   })]);
 }finally{clearTimeout(timer);}
}

async function scanProtectedView(page,options,deadline){
 const {approvedFrame,universal,overview=false,loginDominanceK=0,mainStatus,onLoginDominance}=options;
 try{
   const main=page.mainFrame?.()??page;
   let entries=await (universal?scanUniversal(page,main,deadline):scanReviewed(page,main));
   if(!entries)return {denial:isolationUnavailable()};
   if(!universal){
     if(await page.locator("frameset").count()||entries.length>1&&!approvedFrame)
       return {denial:{status:"FORBIDDEN"}};
     for(const {frame,path} of entries){
       if(!path.length)continue;
       const url=frame.url();
       if(path.length!==1||!approvedFrame(url))return {denial:{status:"FORBIDDEN"}};
       const owner=await frame.frameElement();
       try{
         const source=await owner.evaluate(node=>node instanceof HTMLIFrameElement&&
           !node.hasAttribute("srcdoc")&&node.hasAttribute("src")?node.src:null);
         if(source!==url||frame.url()!==url)return {denial:{status:"FORBIDDEN"}};
       }finally{await owner.dispose();}
     }
   }
   let count=entries.reduce((total,entry)=>total+entry.count,0);
   let [top]=entries;
   if(!universal&&count)return {denial:{status:"FORBIDDEN"}};
   let loginPage=false;
   if(universal){
     const status=mainStatus?.();
     let outside=0,proven=false;
     // Frames can change while the dominance check runs. Rescan (unchanged
     // frames keep their proof) until the final tree matches or the bound is hit.
     for(let round=0;round<6&&performance.now()<deadline;round++){
       if(round){
         entries=await scanUniversal(page,main,deadline);
         if(!entries)return {denial:isolationUnavailable()};
         count=entries.reduce((total,entry)=>total+entry.count,0);
         [top]=entries;
       }
       outside=(top.count||onLoginDominance)&&top.locator.evaluateAll?
         await top.locator.evaluateAll(outsideControls,credentialFields):0;
       if((top.count&&!top.locator.evaluateAll)||!Number.isSafeInteger(outside)||outside<0)return {denial:isolationUnavailable()};
       if(scanMatches(page,main,entries)){proven=true;break;}
     }
     if(!proven||performance.now()>=deadline)return {denial:isolationUnavailable()};
     onLoginDominance?.({credential_fields:top.count,outside_controls:outside});
     loginPage=status===401||top.count>0&&outside<=loginDominanceK;
   }
   const result={entries,mask:entries.map(({locator})=>locator),count,loginPage};
   return loginPage&&!overview?{...result,denial:{status:"FORBIDDEN"}}:result;
 }catch{return {denial:isolationUnavailable()};}
}
