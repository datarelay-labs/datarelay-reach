import {createHash,randomUUID} from "node:crypto";
import {credentialFields,protectedBrowserView} from "./playwright_protected_view.mjs";

// ARIA strings are page data. Never forward Playwright refs, credential values,
// URLs, raw markup, or frame identifiers. A pinned document ref is private.
const roles=new Set(["heading","main","navigation","region","status","alert","group","list","listitem",
 "table","rowgroup","row","columnheader","rowheader","cell","grid","gridcell","img","figure",
 "button","link","tab","tablist","tabpanel","menu","menubar","menuitem","menuitemcheckbox","menuitemradio",
 "tree","treeitem","dialog","alertdialog","checkbox","radio","combobox",
 "listbox","option","textbox","searchbox","switch","slider","spinbutton","text"]);
const interactive=new Set(["button","link","tab","menuitem","menuitemcheckbox","menuitemradio","treeitem","checkbox","radio","combobox","listbox",
 "option","textbox","searchbox","switch","slider","spinbutton"]);
// Only compact observations expose capture-only references for rendered content.
const captureRoles=new Set(["table","grid","img","figure","region","group","tabpanel"]);
const formFields=new Set(["textbox","searchbox","combobox","spinbutton","slider"]);
const flags=["disabled","checked","expanded","selected","pressed","invalid"];
const internalRef=/^(?:f[0-9]+)?e[0-9]+$/u;
const caps={nodes:160,visited:480,text:180,bytes:16384,depth:12,ttlMs:60000,timeout:2000};
const bytes=value=>Buffer.byteLength(JSON.stringify(value));
const plain=value=>value&&Object.getPrototypeOf(value)===Object.prototype;
const clean=value=>typeof value==="string"?Array.from(value.slice(0,caps.text*2).replace(/[\x00-\x1f\x7f-\x9f]/gu," ").trim())
 .slice(0,caps.text).join(""):"";
const linkDigest=value=>typeof value==="string"&&value.length<=2048?
 createHash("sha256").update(value).digest("hex"):null;

function readControl(element,{selector,limit,candidate}){
 if(element.closest(selector))return null;
 const rendered=element.tagName==="SELECT"?
   Array.from(element.selectedOptions).slice(0,limit).map(option=>option.label.slice(0,limit)).join(", "):
   typeof element.value==="string"?element.value:
   element.getAttribute("aria-valuetext")??element.getAttribute("aria-valuenow")??element.innerText;
 const value=typeof rendered==="string"?rendered.slice(0,limit):null;
 if(!candidate)return {name:false,value};
 function hasExplicitLabel(name){
   const normalize=text=>text?.replace(/\s+/gu," ").trim()??"";
   const expected=normalize(name);
   const value=normalize(typeof element.value==="string"?element.value:
     element.isContentEditable?element.innerText:null);
   if(!expected||value&&expected.includes(value))return false;
   const excluded='input, textarea, select, [contenteditable], [role="textbox"], [data-secret], [hidden], [aria-hidden="true"]';
   const plainLabel=label=>{
     if(!label||label.closest(excluded))return "";
     const walker=document.createTreeWalker(label,NodeFilter.SHOW_TEXT);
     let text="",node;
     while((node=walker.nextNode())&&text.length<=512){
       if(!node.parentElement?.closest(excluded))text+=" "+node.nodeValue;
     }
     return normalize(text);
   };
   const labels=[element.getAttribute("aria-label"),element.getAttribute("placeholder"),
     ...Array.from(element.labels??[],plainLabel)];
   const labelledBy=element.getAttribute("aria-labelledby")?.trim().split(/\s+/u)??[];
   if(labelledBy.length){
     const external=labelledBy.map(id=>plainLabel(element.getRootNode().getElementById?.(id)));
     if(external.every(Boolean))labels.push(external.join(" "));
   }
   return labels.some(label=>normalize(label)===expected);
 }
 return {name:hasExplicitLabel(candidate),value};
}
const controlValueOptions={selector:credentialFields,limit:caps.text*2};

function changes(previous,next){
 const before=previous.map(item=>JSON.stringify(item)),after=next.map(item=>JSON.stringify(item));
 const common=Math.min(before.length,after.length);
 let start=0,end=0;
 while(start<common&&before[start]===after[start])start++;
 while(end<common-start&&before[before.length-1-end]===after[after.length-1-end])end++;
 return {start,delete_count:before.length-start-end,items:next.slice(start,next.length-end)};
}

export function createSemanticObserver(page,approvedFrame=null,universal=false,fileTransfer=false){
 let active=null,epoch=0;
 function release(state){
   for(const {handle} of state?.refs.values()??[])if(handle)void handle.dispose().catch(()=>{});
 }
 function invalidate(){epoch++;release(active);active=null;}
 // Framenavigated also fires for History API changes, including same-document
 // DP navigation. Replacing a node without navigation removes its ARIA ref.
 page.on?.("framenavigated",invalidate);
 page.on?.("frameattached",invalidate);
 page.on?.("framedetached",invalidate);
 const protectedView=()=>protectedBrowserView(page,{approvedFrame,universal});
 const sameScope=(left,right)=>JSON.stringify(left)===JSON.stringify(right);
 const refKey=(ref,frameRef)=>frameRef?frameRef+"/"+ref:ref;
 const refLocator=(ref,frameRef)=>(frameRef?page.locator("aria-ref="+frameRef).contentFrame():page).locator("aria-ref="+ref);

 async function snapshot({view,since},scope){
   const previous=active;
   active=null;
   release(previous);
   if(await protectedView())return {status:"FORBIDDEN"};
   const revision=randomUUID(),observed=scope(),documentEpoch=epoch;
   const comparable=previous?.revision===since&&previous?.view===view&&previous.documentEpoch===documentEpoch&&
     Date.now()<previous.expires&&sameScope(previous.observed,observed);
   const priorRefs=new Map(comparable?[...previous.refs].map(([ref,value])=>[refKey(value.ref,value.frameRef),{...value,opaque:ref}]):[]);
   const tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:caps.depth,timeout:caps.timeout});
   if(!Array.isArray(tree))return {status:"BROWSER_UNAVAILABLE"};
   if(epoch!==documentEpoch||!sameScope(scope(),observed)||await protectedView())
     return {status:"SURFACE_NOT_OBSERVED"};
   const items=[],refs=new Map(),seen=new Set(),fields=[];
   let visited=0,total=0,truncated=false;
   function project(nodes,depth=0,frameRef=null){
     if(!Array.isArray(nodes))return;
     for(const node of nodes){
       if(!plain(node))continue;
       if(++visited>caps.visited||items.length>=caps.nodes){truncated=true;return;}
       const {role,ref}=node;
       if(typeof ref==="string"&&!internalRef.test(ref))continue;
       if(role==="iframe"){
         if(approvedFrame&&!frameRef&&typeof ref==="string")project(node.children,depth+1,ref);
         if(truncated)return;
         continue;
       }
       if(role==="document"){
         if(frameRef)project(node.children,depth,frameRef);
         if(truncated)return;
         continue;
       }
       const key=refKey(ref,frameRef);
       const actionable=interactive.has(role),rawName=typeof node.name==="string"?node.name:"";
       const form=formFields.has(role);
       const fieldName=clean(node.name);
       const text=form?"":clean(node.text);
       if(roles.has(role)&&(view!=="interactive"||actionable)){
         const item={role,depth,...(fieldName?{name:fieldName}:{}),...(text?{text}:{})};
         for(const key of flags)if(typeof node[key]==="boolean"||(["checked","pressed"].includes(key)&&node[key]==="mixed"))item[key]=node[key];
         const box=node.box;
       if((actionable||captureRoles.has(role))&&typeof ref==="string"&&internalRef.test(ref)&&rawName.length<=512&&!seen.has(key)&&plain(box)&&
            ["x","y","width","height"].every(key=>Number.isFinite(box[key]))&&box.width>0&&box.height>0){
           const prior=priorRefs.get(key);
           const link=role==="link"?linkDigest(node.url):null;
           const opaque=prior?.role===role&&prior.name===rawName&&prior.link===link?prior.opaque:randomUUID();
           item.ref=opaque;
           if(!actionable)item.capture_only=true;
           refs.set(opaque,{ref,frameRef,role,name:rawName,link});
           seen.add(key);
         }
         total+=bytes(item)+1;
         if(total>caps.bytes){if(item.ref)refs.delete(item.ref);truncated=true;return;}
         items.push(item);
         if(form&&item.ref)fields.push({item,ref,frameRef,candidate:rawName});
         else if(form)delete item.name;
       }
       if(!form)project(node.children,depth+1,frameRef);
       if(truncated)return;
     }
   }
   project(tree);
   // Check explicit labels independently of the accessibility tree's derived names.
   const details=await Promise.all(fields.map(({ref,frameRef,candidate})=>
     refLocator(ref,frameRef).evaluate(readControl,{...controlValueOptions,candidate},
       {timeout:caps.timeout}).catch(()=>null)));
   for(const [index,field] of fields.entries()){
     const detail=details[index];
     if(!detail?.name)delete field.item.name;
     if(detail?.value==null)continue;
     const value=clean(detail.value);
     const size=bytes({value})-1;
     if(total+size>caps.bytes){truncated=true;continue;}
     field.item.value=value;
     total+=size;
   }
   if(epoch!==documentEpoch||!sameScope(scope(),observed)||await protectedView())
     return {status:"SURFACE_NOT_OBSERVED"};
   if(fileTransfer&&!truncated){
     const inputs=page.locator('input[type="file"]');
     const count=Math.min(16,await inputs.count());
     for(let index=0;index<count;index++){
       if(items.length>=caps.nodes){truncated=true;break;}
       const handle=await inputs.nth(index).elementHandle({timeout:caps.timeout}).catch(()=>null);
       if(!handle)continue;
       const properties=await handle.evaluate(node=>{
         if(!node.matches('input[type="file"]'))return null;
         const label=node.getAttribute("aria-label")||[...node.labels??[]].map(item=>item.textContent).join(" ");
         return {name:label,disabled:node.matches(":disabled"),multiple:node.multiple};
       }).catch(()=>null);
       if(!properties){await handle.dispose();continue;}
       const ref=randomUUID(),name=clean(properties.name);
       const item={role:"file",depth:0,ref,...(name?{name}:{}),disabled:properties.disabled,multiple:properties.multiple};
       total+=bytes(item)+1;
       if(total>caps.bytes){await handle.dispose();truncated=true;break;}
       items.push(item);
       refs.set(ref,{handle,name});
     }
     if(epoch!==documentEpoch||!sameScope(scope(),observed)||await protectedView()){
       release({refs});
       return {status:"SURFACE_NOT_OBSERVED"};
     }
   }
   active={revision,observed,documentEpoch,refs,view,items,expires:Date.now()+caps.ttlMs};
   const data={...observed,revision,view,items,truncated};
   if(comparable){
     const delta={...observed,revision,view,truncated,format:"delta",base_revision:since,...changes(previous.items,items)};
     if(bytes(delta)<bytes(data))return {status:"OK",data:delta};
   }
   return {status:"OK",data:since===undefined?data:{...data,format:"full"}};
 }

 async function resolve({revision,ref},scope,useElement=null){
   const current=active,before=scope();
   const valid=()=>active===current&&current?.revision===revision&&Date.now()<current.expires&&
     epoch===current.documentEpoch&&sameScope(scope(),current.observed)&&sameScope(before,current.observed);
   if(await protectedView())return {status:"FORBIDDEN"};
   if(!valid())return {status:"STALE_REFERENCE"};
   const selected=current.refs.get(ref);
   if(!selected)return {status:"STALE_REFERENCE"};
   if(selected.handle){
     const element=selected.handle;
     const stillCurrent=async()=>valid()&&!await protectedView()&&
       await element.evaluate(node=>node.isConnected&&node.matches('input[type="file"]')).catch(()=>false)&&valid();
     if(!await stillCurrent())return {status:"STALE_REFERENCE"};
     const enabled=await element.isEnabled();
     const data={...before,ref,role:"file",...(selected.name?{name:selected.name}:{}),enabled};
     return useElement?useElement({data,element,frame:page.mainFrame(),stillCurrent}):{status:"OK",data};
   }
   // A locator-level AI snapshot replaces Playwright's current reference
   // map with just that subtree. Refresh the same page tree so resolving one
   // reference does not invalidate its siblings.
   const tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:caps.depth,timeout:caps.timeout});
   let visited=0;
   function find(nodes,frameRef=null){
     if(!Array.isArray(nodes))return null;
     for(const node of nodes){
       if(++visited>caps.visited)return null;
       if(!plain(node)||(typeof node.ref==="string"&&!internalRef.test(node.ref)))continue;
       if(node.role==="iframe"){
         if(!frameRef&&selected.frameRef&&node.ref===selected.frameRef){
           const child=find(node.children,node.ref);
           if(child)return child;
         }
         continue;
       }
       if(node.role!=="document"&&node.ref===selected.ref&&frameRef===selected.frameRef)return node;
       const child=formFields.has(node.role)?null:find(node.children,frameRef);
       if(child)return child;
     }
     return null;
   }
   const node=find(tree);
   if(!node||!valid()||await protectedView())return {status:"STALE_REFERENCE"};
   const locator=refLocator(selected.ref,selected.frameRef);
   if(await locator.count()!==1||!await locator.isVisible())return {status:"STALE_REFERENCE"};
   const element=await locator.elementHandle({timeout:caps.timeout});
   try{
     const stillCurrent=async()=>valid()&&!await protectedView()&&
       (await element.evaluate(node=>node.isConnected))===true&&valid();
     const frame=await element?.ownerFrame();
     const expectedFrame=selected.frameRef?frame?.parentFrame()===page.mainFrame()&&approvedFrame?.(frame.url()):
       frame===page.mainFrame();
     if(!expectedFrame||node.role!==selected.role||(node.name??"")!==selected.name||
        (node.role==="link"&&linkDigest(node.url)!==selected.link)||!await stillCurrent())return {status:"STALE_REFERENCE"};
     // ARIA child boxes use the frame viewport. ElementHandle returns coordinates in the main viewport.
     const box=selected.frameRef?await element.boundingBox({timeout:caps.timeout}):node.box;
     if(!plain(box)||!["x","y","width","height"].every(key=>Number.isFinite(box[key]))||box.width<=0||box.height<=0||
        !await stillCurrent())return {status:"STALE_REFERENCE"};
     const data={...before,ref,role:node.role,...(!formFields.has(node.role)&&selected.name?{name:clean(selected.name)}:{}),
       box:{x:box.x,y:box.y,width:box.width,height:box.height},enabled:node.disabled!==true,
       ...(!interactive.has(node.role)?{capture_only:true}:{})};
     const matchesLink=href=>selected.link!==null&&linkDigest(href)===selected.link;
     if(useElement)return await useElement({data,element,locator,frame,stillCurrent,matchesLink});
     if(formFields.has(node.role)){
       const detail=await element.evaluate(readControl,controlValueOptions).catch(()=>null);
       if(!await stillCurrent())return {status:"STALE_REFERENCE"};
       if(detail?.value!=null)data.value=clean(detail.value);
     }
     return {status:"OK",data};
   }catch(error){
     if(!valid())return {status:"STALE_REFERENCE"};
     throw error;
   }finally{await element?.dispose();}
 }
 return Object.freeze({snapshot,resolve,invalidate});
}
