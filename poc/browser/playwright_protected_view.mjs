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
const mainDocuments=new WeakMap();

// Follows the main frame's documents. The page is not read at construction. An event is "restated" when it
// loaded no document and left the address as it was, which is what a History API call that restates the
// current address does. A document load, a reload and every address change are never restated.
function mainDocument(page){
 let state=mainDocuments.get(page);
 if(!state){
   state={loads:0,address:undefined,baselineLoads:undefined,restated:false};
   mainDocuments.set(page,state);
   page.on?.("response",response=>{
     try{
       const request=response.request();
       if(request.isNavigationRequest()&&request.resourceType()==="document"&&request.frame()===page.mainFrame())state.loads++;
     }catch{/* Playwright may not have a frame for an early navigation request. */}
   });
   page.on?.("framenavigated",frame=>{
     if(!frame||frame!==page.mainFrame?.()||typeof frame.url!=="function")return;
     const address=frame.url();
     state.restated=state.address!==undefined&&address===state.address&&state.loads===state.baselineLoads;
     state.address=address;state.baselineLoads=state.loads;
   });
 }
 return state;
}

// Records the document an observation is made against, so the first later event can be judged.
export function baselineMainDocument(page){
 const state=mainDocument(page),main=page.mainFrame?.();
 if(state.address===undefined&&typeof main?.url==="function"){state.address=main.url();state.baselineLoads=state.loads;}
}

export const restatedMainDocument=(page,frame)=>{
 const state=mainDocument(page);
 return !!frame&&frame===page.mainFrame?.()&&state.restated;
};

export function frameVersion(page,frame){
 let versions=frameVersions.get(page);
 if(!versions){
   versions=new WeakMap();
   frameVersions.set(page,versions);
   mainDocument(page);
   const changed=frame=>{
     if(!frame||restatedMainDocument(page,frame))return;
     versions.set(frame,(versions.get(frame)??0)+1);
     for(const child of frame.childFrames?.()??[])changed(child);
   };
   for(const event of ["frameattached","framenavigated","framedetached"])page.on?.(event,changed);
 }
 return versions.get(frame)??0;
}

const sameFrames=(left,right)=>left.length===right.length&&left.every((frame,index)=>frame===right[index]);

// A frame that does not answer in time is left out of what is read; it never holds the page.
const FRAME_SCAN_MS=1500;
function within(promise,ms){
 let timer;
 return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("Frame scan stalled")),ms);})])
   .finally(()=>clearTimeout(timer));
}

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
 const cache=new Map(),stalled=new Map(),loose=new Map();
 for(let attempt=0;attempt<12&&performance.now()<deadline;attempt++){
   const topology=enumerate(page,main);
   for(const frame of cache.keys())if(!topology.has(frame))cache.delete(frame);
   const pending=[...topology.values()].filter(({frame,children,version})=>{
     const previous=cache.get(frame);
     return stalled.get(frame)!==version&&(previous?.version!==version||!sameFrames(previous.children,children));
   });
   for(let start=0;start<pending.length&&performance.now()<deadline;start+=16){
     await Promise.all(pending.slice(start,start+16).map(async entry=>{
       const {frame,children,version}=entry;
       cache.delete(frame);
       if(frame.isDetached?.()||frameVersion(page,frame)!==version)return;
       try{
         const document=frame===main?page:frame;
         const locator=document.locator(credentialFields);
         const read=Promise.all([locator.count(),page.frames?document.locator(frames).count():0]);
         // Only a child frame is given up on. A main document that does not answer is a wedged renderer: the call stays
         // pending so the operation timeout reports it and disposes the binding, instead of a misleading isolation refusal.
         const [count,owners]=await (frame===main?read:within(read,FRAME_SCAN_MS));
         if(frameVersion(page,frame)===version){
           if(owners===children.length)cache.set(frame,{...entry,locator,count});
           // The document's own credential count is valid even while its child frames keep changing.
           else loose.set(frame,{...entry,locator,count});
         }
       }catch(error){
         // A detached frame drops out of the next enumeration. A live frame that stalls is not asked again
         // for the same document; an unreadable one is retried and, if it stays unreadable, left out.
         if(error?.message==="Frame scan stalled")stalled.set(frame,version);
       }
     }));
   }
   const final=enumerate(page,main);
   const entries=[...final.values()].flatMap(entry=>{
     const proof=cache.get(entry.frame);
     return proof?.version===entry.version&&sameFrames(proof.children,entry.children)?
       [{...proof,path:entry.path}]:[];
   });
   if(entries.length===final.size&&scanMatches(page,main,entries))return {entries,omitted:0};
   if(attempt<11&&performance.now()<deadline)await new Promise(resolve=>setTimeout(resolve,25));
 }
 // The tree did not settle or some frames never answered. Keep every frame that is proven for its current
 // document and leave the others out; only an unproven main document leaves nothing to read.
 const final=enumerate(page,main);
 const entries=[...final.values()].flatMap(entry=>{
   const proof=cache.get(entry.frame);
   if(proof?.version===entry.version&&sameFrames(proof.children,entry.children))return [{...proof,path:entry.path}];
   const own=loose.get(entry.frame);
   return own?.version===entry.version?[{...own,children:entry.children,path:entry.path}]:[];
 });
 return entries[0]?.frame===main?{entries,omitted:final.size-entries.length}:undefined;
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
   const scanned=universal?await scanUniversal(page,main,deadline):{entries:await scanReviewed(page,main),omitted:0};
   if(!scanned)return {denial:isolationUnavailable()};
   let {entries,omitted}=scanned;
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
         const again=await scanUniversal(page,main,deadline);
         if(!again)return {denial:isolationUnavailable()};
         ({entries,omitted}=again);
         count=entries.reduce((total,entry)=>total+entry.count,0);
         [top]=entries;
       }
       outside=(top.count||onLoginDominance)&&top.locator.evaluateAll?
         await top.locator.evaluateAll(outsideControls,credentialFields):0;
       if((top.count&&!top.locator.evaluateAll)||!Number.isSafeInteger(outside)||outside<0)return {denial:isolationUnavailable()};
       if(omitted||scanMatches(page,main,entries)){proven=true;break;}
     }
     if(!proven||performance.now()>=deadline)return {denial:isolationUnavailable()};
     onLoginDominance?.({credential_fields:top.count,outside_controls:outside});
     loginPage=status===401||top.count>0&&outside<=loginDominanceK;
   }
   const result={entries,count,loginPage,omitted};
   return loginPage&&!overview?{...result,denial:{status:"FORBIDDEN"}}:result;
 }catch{return {denial:isolationUnavailable()};}
}
