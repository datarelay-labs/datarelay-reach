import {createHash,randomUUID} from "node:crypto";
import {credentialFields,isolationUnavailable,protectedBrowserView} from "./playwright_protected_view.mjs";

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
const digest=value=>createHash("sha256").update(value).digest("hex");
const linkDigest=value=>typeof value==="string"&&value.length<=2048?digest(value):null;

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
const boxKeys=["x","y","width","height"];
const geometry=box=>plain(box)&&boxKeys.every(key=>Number.isFinite(box[key]))&&box.width>0&&box.height>0?
 {x:box.x,y:box.y,width:box.width,height:box.height}:null;
const sameBox=(left,right)=>left&&right&&boxKeys.every(key=>left[key]===right[key]);
const frameField=path=>path.length?{frame:path}:{};

function readProjection(element,{selector,hint,generic,mixed,limit,depth}){
 if(element.closest(selector))return {credential:true};
 // A control can inherit its accessible name from a credential input through
 // aria-labelledby or by including that input in its name-from-content subtree.
 const containsCredential=node=>{
   if(!node)return false;
   if(node.matches?.(selector)||node.querySelector(selector))return true;
   if(node.shadowRoot&&containsCredential(node.shadowRoot))return true;
   return [...node.querySelectorAll("*")].some(child=>child.shadowRoot&&containsCredential(child.shadowRoot));
 };
 const root=element.getRootNode?.();
 const ids=mixed?[element.getAttribute("aria-labelledby"),element.getAttribute("aria-owns")]
   .filter(Boolean).join(" ").trim().split(/\s+/u):[];
 const safeName=!mixed||(!containsCredential(element)&&
   !ids.some(id=>id&&containsCredential(root?.getElementById(id))));
 const label=hint?(element.getAttribute("title")?.trim()||element.getAttribute("aria-label")?.trim()||
   element.querySelector("svg title")?.textContent?.trim()||"").slice(0,120):"";
 if(!generic)return {label,safeName};
 // Playwright may fold an input's snapshot text into a generic ancestor.
 // Read DOM text nodes, skipping form controls and credential subtrees.
 const skip=selector+", input, textarea, select, [contenteditable], [role=textbox], [hidden], [aria-hidden=true], script, style";
 const walker=document.createTreeWalker(element,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT,{
   acceptNode:node=>node.nodeType===Node.ELEMENT_NODE&&node.matches(skip)?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_ACCEPT
 });
 let text="",truncated=false,visited=0;
 for(let node=walker.nextNode();node;node=walker.nextNode()){
   if(++visited>limit){truncated=true;break;}
   let nesting=0;
   for(let parent=node.parentNode;parent!==element;parent=parent.parentNode){
     if(++nesting>=depth){truncated=true;break;}
   }
   if(node.nodeType===Node.TEXT_NODE&&text.length<limit)text+=" "+node.nodeValue.slice(0,limit-text.length);
 }
 return {text:text.replace(/\s+/gu," ").trim(),truncated,safeName};
}

function credentialGeometry(elements,limit){
 return elements.slice(0,limit).map(element=>{
   const {x,y,width,height}=element.getBoundingClientRect();
   return {x:Math.round(x),y:Math.round(y),width:Math.round(width),height:Math.round(height)};
 });
}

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
 const refKey=(ref,path)=>path.join(".")+"/"+ref;
 const refLocator=(ref,frame)=>(frame===page.mainFrame?.()?page:frame).locator("aria-ref="+ref);

 async function snapshot({view,since},scope){
   const previous=active;
   active=null;
   release(previous);
   const revision=randomUUID(),observed=scope(),documentEpoch=epoch;
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   const {entries,count}=isolation;
   const comparable=previous?.revision===since&&previous?.view===view&&previous.documentEpoch===documentEpoch&&
     Date.now()<previous.expires&&sameScope(previous.observed,observed);
   const priorRefs=new Map(comparable?[...previous.refs].filter(([,value])=>value.path)
     .map(([ref,value])=>[refKey(value.ref,value.path),{...value,opaque:ref}]):[]);
   const tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:caps.depth,timeout:caps.timeout});
   if(!Array.isArray(tree))return {status:"BROWSER_UNAVAILABLE"};
   const current=()=>epoch===documentEpoch&&sameScope(scope(),observed);
   if(!current())return {status:"SURFACE_NOT_OBSERVED"};
   const items=[],refs=new Map(),seen=new Set(),generics=[];
   let visited=0,total=0,truncated=false;
   const append=(item,selected=null)=>{
     const size=bytes(item)+1;
     if(items.length>=caps.nodes||total+size>caps.bytes){truncated=true;return false;}
     total+=size;
     items.push(item);
     if(selected)refs.set(item.ref,selected);
     return true;
   };
   const byFrame=new Map(entries.map(entry=>[entry.frame,entry]));
   try{
     await Promise.all(entries.map(async entry=>{
       entry.boxes=entry.count?await entry.locator.evaluateAll(credentialGeometry,caps.nodes):[];
     }));
   }catch{return isolationUnavailable();}
   for(const {path,boxes,count:fieldCount} of entries){
     if(fieldCount>boxes.length)truncated=true;
     for(const box of boxes){
       const bounds=geometry(box);
       if(bounds&&!append({role:"textbox",credential:true,box:bounds,...frameField(path)}))break;
     }
   }
   let exhausted=false,frameUnavailable=false;
   const frameRefs=new Map();
   async function project(nodes,entry,depth=0){
     if(!Array.isArray(nodes))return;
     for(const node of nodes){
       if(!plain(node))continue;
       if(++visited>caps.visited||items.length>=caps.nodes){truncated=exhausted=true;return;}
       const {role,ref}=node,{path,frame,boxes}=entry;
       const validRef=typeof ref==="string"&&internalRef.test(ref);
       if(typeof ref==="string"&&!validRef)continue;
       if(depth>=caps.depth)truncated=true;
       if(role==="iframe"){
         if((universal||approvedFrame&&!path.length)&&validRef&&Array.isArray(node.children)){
           const owner=await refLocator(ref,frame).elementHandle({timeout:caps.timeout}).catch(()=>null);
           const child=await owner?.contentFrame().catch(()=>null);
           await owner?.dispose();
           const target=byFrame.get(child);
           if(!target||target.path.length!==path.length+1||!path.every((index,i)=>target.path[i]===index)){
             frameUnavailable=true;
             return;
           }
           frameRefs.set(refKey(ref,path),target.path);
           await project(node.children,target,depth+1);
         }
       }else if(role==="document"){
         if(path.length)await project(node.children,entry,depth);
       }else if(!boxes.some(box=>sameBox(node.box,box))){
         const key=refKey(ref,path);
         const generic=universal&&role==="generic"&&node.cursor==="pointer"&&validRef;
         const actionable=interactive.has(role)||generic;
         const form=formFields.has(role),box=geometry(node.box);
         const rawName=typeof node.name==="string"?node.name:"";
         const candidate=validRef&&box&&rawName.length<=512&&!seen.has(key)&&(actionable||captureRoles.has(role));
         if((generic||roles.has(role))&&(view!=="interactive"||actionable)){
           const locator=validRef?refLocator(ref,frame):null;
           const unnamed=actionable&&!rawName;
           const detail=locator&&(generic||unnamed||boxes.length)?
             await locator.evaluate(readProjection,{selector:credentialFields,hint:unnamed&&!generic,generic,
               mixed:boxes.length>0,limit:caps.visited,depth:caps.depth},{timeout:caps.timeout}).catch(()=>null):null;
           if(detail?.credential||locator&&boxes.length&&!detail)continue;
           const field=locator&&form?await locator.evaluate(readControl,{...controlValueOptions,candidate:rawName},
             {timeout:caps.timeout}).catch(()=>null):null;
           const safeRaw=!boxes.length||detail?.safeName;
           const name=!generic&&safeRaw&&(!form||field?.name)?clean(rawName):"";
           const text=form?"":clean(generic?detail?.text:safeRaw||!node.box?node.text:"");
           const item={role,depth,...frameField(path),...(name?{name}:{}),...(text?{text}:{}),
             ...(actionable&&box?{box}:{}),...(generic?{clickable:true}:{}),
             ...(unnamed&&detail?.label?{label_hint:clean(detail.label).slice(0,120)}:{}),
             ...(field?.value!=null?{value:clean(field.value)}:{})};
           for(const flag of flags)if(typeof node[flag]==="boolean"||(["checked","pressed"].includes(flag)&&node[flag]==="mixed"))
             item[flag]=node[flag];
           let selected=null;
           if(candidate&&(!generic||detail)){
             const prior=priorRefs.get(key);
             const link=role==="link"?linkDigest(node.url):null;
             const nameDigest=digest(rawName);
             item.ref=prior?.frame===frame&&prior.role===role&&prior.nameDigest===nameDigest&&prior.link===link?
               prior.opaque:randomUUID();
             if(!actionable)item.capture_only=true;
             selected={ref,frame,path,role,nameDigest,link,clickable:generic,name};
             seen.add(key);
           }
           if(generic){
             if(detail?.truncated)truncated=true;
             if(selected)generics.push({item,selected});
           }else if(!append(item,selected)){exhausted=true;return;}
         }
         if(!form)await project(node.children,entry,depth+1);
       }
       if(exhausted||frameUnavailable)return;
     }
   }
   await project(tree,entries.find(entry=>!entry.path.length));
   if(frameUnavailable)return isolationUnavailable();
   // Prefer smaller and deeper targets when the remaining item budget is tight.
   const area=({item:{box}})=>box.width*box.height;
   generics.sort((left,right)=>area(left)-area(right)||right.item.depth-left.item.depth);
   for(const {item,selected} of generics)if(!append(item,selected))break;
   const after=await protectedView();
   if(after.denial)return after.denial;
   if(!current())return {status:"SURFACE_NOT_OBSERVED"};
   if(!entries.every(({frame,path,count:fields})=>after.entries.some(entry=>
     entry.frame===frame&&sameScope(entry.path,path)&&entry.count===fields)))return isolationUnavailable();
   if(fileTransfer&&!truncated){
     const inputs=page.locator('input[type="file"]');
     const count=Math.min(16,await inputs.count());
     for(let index=0;index<count;index++){
       if(items.length>=caps.nodes){truncated=true;break;}
       const handle=await inputs.nth(index).elementHandle({timeout:caps.timeout}).catch(()=>null);
       if(!handle)continue;
       const properties=await handle.evaluate((node,selector)=>{
         if(!node.matches('input[type="file"]')||node.closest(selector))return null;
         const label=node.getAttribute("aria-label")||[...node.labels??[]].map(item=>item.textContent).join(" ");
         return {name:label,disabled:node.matches(":disabled"),multiple:node.multiple};
       },credentialFields).catch(()=>null);
       if(!properties){await handle.dispose();continue;}
       const ref=randomUUID(),name=clean(properties.name);
       const item={role:"file",depth:0,ref,...(name?{name}:{}),disabled:properties.disabled,multiple:properties.multiple};
       total+=bytes(item)+1;
       if(total>caps.bytes){await handle.dispose();truncated=true;break;}
       items.push(item);
       refs.set(ref,{handle,name});
     }
     const verified=await protectedView();
     if(verified.denial||!current()){
       release({refs});
       return verified.denial??{status:"SURFACE_NOT_OBSERVED"};
     }
   }
   active={revision,observed,documentEpoch,refs,view,items,frameRefs,expires:Date.now()+caps.ttlMs};
   const data={...observed,revision,view,items,truncated,credential_fields:count};
   if(comparable){
     const delta={...observed,revision,view,truncated,credential_fields:count,format:"delta",base_revision:since,...changes(previous.items,items)};
     if(bytes(delta)<bytes(data))return {status:"OK",data:delta};
   }
   return {status:"OK",data:since===undefined?data:{...data,format:"full"}};
 }

 async function resolve({revision,ref},scope,useElement=null){
   const current=active,before=scope();
   const valid=()=>active===current&&current?.revision===revision&&Date.now()<current.expires&&
     epoch===current.documentEpoch&&sameScope(scope(),current.observed)&&sameScope(before,current.observed);
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   if(!valid())return {status:"STALE_REFERENCE"};
   const selected=current.refs.get(ref);
   if(!selected)return {status:"STALE_REFERENCE"};
   if(selected.handle){
     const element=selected.handle;
     const stillCurrent=async()=>valid()&&!(await protectedView()).denial&&
       await element.evaluate((node,selector)=>node.isConnected&&node.matches('input[type="file"]')&&
         !node.closest(selector),credentialFields).catch(()=>false)&&valid();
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
   function find(nodes,path=[]){
     if(!Array.isArray(nodes))return null;
     for(const node of nodes){
       if(++visited>caps.visited)return null;
       if(!plain(node)||(typeof node.ref==="string"&&!internalRef.test(node.ref)))continue;
       if(node.role==="iframe"){
         const next=current.frameRefs.get(refKey(node.ref,path));
         if(next&&next.every((index,i)=>selected.path[i]===index)){
           const child=find(node.children,next);
           if(child)return child;
         }
         continue;
       }
       if(node.role!=="document"&&node.ref===selected.ref&&refKey(node.ref,path)===refKey(selected.ref,selected.path))return node;
       const child=formFields.has(node.role)?null:find(node.children,path);
       if(child)return child;
     }
     return null;
   }
   const node=find(tree);
   const verified=await protectedView();
   if(verified.denial)return verified.denial;
   if(!node||!valid())return {status:"STALE_REFERENCE"};
   const locator=refLocator(selected.ref,selected.frame);
   if(await locator.count()!==1||!await locator.isVisible())return {status:"STALE_REFERENCE"};
   const element=await locator.elementHandle({timeout:caps.timeout});
   try{
     const stillCurrent=async()=>valid()&&!(await protectedView()).denial&&
       await element.evaluate((node,selector)=>node.isConnected&&!node.closest?.(selector),credentialFields)&&valid();
     const frame=await element?.ownerFrame();
     const expectedFrame=frame===selected.frame&&verified.entries.some(entry=>
       entry.frame===frame&&sameScope(entry.path,selected.path));
     if(!expectedFrame||node.role!==selected.role||digest(node.name??"")!==selected.nameDigest||
        (node.role==="link"&&linkDigest(node.url)!==selected.link)||!await stillCurrent())return {status:"STALE_REFERENCE"};
     // ARIA child boxes use the frame viewport. ElementHandle returns coordinates in the main viewport.
     const box=selected.path.length?await element.boundingBox({timeout:caps.timeout}):node.box;
     if(!plain(box)||!["x","y","width","height"].every(key=>Number.isFinite(box[key]))||box.width<=0||box.height<=0||
        !await stillCurrent())return {status:"STALE_REFERENCE"};
     if(selected.clickable&&node.cursor!=="pointer")return {status:"STALE_REFERENCE"};
     const data={...before,ref,role:node.role,...frameField(selected.path),...(selected.clickable?{clickable:true}:{}),...(!formFields.has(node.role)&&selected.name?{name:selected.name}:{}),
       box:{x:box.x,y:box.y,width:box.width,height:box.height},enabled:node.disabled!==true,
       ...(!selected.clickable&&!interactive.has(node.role)?{capture_only:true}:{})};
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
