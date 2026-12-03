import {createHash,randomUUID} from "node:crypto";
import {protectedBrowserView} from "./playwright_protected_view.mjs";

// ARIA strings are page data. Never forward Playwright refs, form values,
// URLs, raw markup, or frames. A pinned same-document ref is private.
const roles=new Set(["heading","main","navigation","region","status","alert","group","list","listitem",
 "table","rowgroup","row","columnheader","rowheader","cell","grid","gridcell",
 "button","link","tab","tablist","tabpanel","menu","menubar","menuitem","menuitemcheckbox","menuitemradio",
 "tree","treeitem","dialog","alertdialog","checkbox","radio","combobox",
 "listbox","option","textbox","searchbox","switch","slider","spinbutton","text"]);
const interactive=new Set(["button","link","tab","menuitem","menuitemcheckbox","menuitemradio","treeitem","checkbox","radio","combobox","listbox",
 "option","textbox","searchbox","switch","slider","spinbutton"]);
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

function changes(previous,next){
 const before=previous.map(item=>JSON.stringify(item)),after=next.map(item=>JSON.stringify(item));
 const common=Math.min(before.length,after.length);
 let start=0,end=0;
 while(start<common&&before[start]===after[start])start++;
 while(end<common-start&&before[before.length-1-end]===after[after.length-1-end])end++;
 return {start,delete_count:before.length-start-end,items:next.slice(start,next.length-end)};
}

export function createSemanticObserver(page,approvedFrame=null){
 let active=null,epoch=0;
 function invalidate(){epoch++;active=null;}
 // Framenavigated also fires for History API changes, including same-document
 // DP navigation. Replacing a node without navigation removes its ARIA ref.
 page.on?.("framenavigated",frame=>{if(frame===page.mainFrame?.())invalidate();});
 const protectedView=()=>protectedBrowserView(page,{approvedFrame,semantic:true});
 const sameScope=(left,right)=>JSON.stringify(left)===JSON.stringify(right);

 async function snapshot({view,since},scope){
   const previous=active;
   active=null;
   if(await protectedView())return {status:"FORBIDDEN"};
   const revision=randomUUID(),observed=scope(),documentEpoch=epoch;
   const comparable=previous?.revision===since&&previous?.view===view&&previous.documentEpoch===documentEpoch&&
     Date.now()<previous.expires&&sameScope(previous.observed,observed);
   const priorRefs=new Map(comparable?[...previous.refs].map(([ref,value])=>[value.ref,{...value,opaque:ref}]):[]);
   const tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:caps.depth,timeout:caps.timeout});
   if(!Array.isArray(tree))return {status:"BROWSER_UNAVAILABLE"};
   if(epoch!==documentEpoch||!sameScope(scope(),observed)||await protectedView())
     return {status:"SURFACE_NOT_OBSERVED"};
   const items=[],refs=new Map(),seen=new Set(),fieldLabels=[];
   let visited=0,total=0,truncated=false;
   function project(nodes,depth=0){
     if(!Array.isArray(nodes))return;
     for(const node of nodes){
       if(!plain(node))continue;
       if(++visited>caps.visited||items.length>=caps.nodes){truncated=true;return;}
       const {role,ref}=node;
       if(role==="iframe"||role==="document"||(typeof ref==="string"&&!internalRef.test(ref)))continue;
       const actionable=interactive.has(role),rawName=typeof node.name==="string"?node.name:"";
       const form=formFields.has(role);
       const fieldName=clean(node.name);
       const text=form?"":clean(node.text);
       if(roles.has(role)&&(view!=="interactive"||actionable)){
         const item={role,depth,...(fieldName?{name:fieldName}:{}),...(text?{text}:{})};
         for(const key of flags)if(typeof node[key]==="boolean"||(["checked","pressed"].includes(key)&&node[key]==="mixed"))item[key]=node[key];
         const box=node.box;
       if(actionable&&typeof ref==="string"&&internalRef.test(ref)&&rawName.length<=512&&!seen.has(ref)&&plain(box)&&
            ["x","y","width","height"].every(key=>Number.isFinite(box[key]))&&box.width>0&&box.height>0){
           const prior=priorRefs.get(ref);
           const link=role==="link"?linkDigest(node.url):null;
           const opaque=prior?.role===role&&prior.name===rawName&&prior.link===link?prior.opaque:randomUUID();
           item.ref=opaque;
           refs.set(opaque,{ref,role,name:rawName,link});
           seen.add(ref);
         }
         total+=bytes(item)+1;
         if(total>caps.bytes){if(item.ref)refs.delete(item.ref);truncated=true;return;}
         items.push(item);
         if(form&&fieldName&&item.ref)fieldLabels.push({item,ref,candidate:rawName});
         else if(form)delete item.name;
       }
       if(!form)project(node.children,depth+1);
       if(truncated)return;
     }
   }
   project(tree);
   // Independently confirm names on form controls. The accessibility tree can derive a name from another field.
   // Inspect explicit labels in the browser and return a boolean so a field value never crosses the boundary.
   await Promise.all(fieldLabels.map(async({item,ref,candidate})=>{
     const matches=await page.locator("aria-ref="+ref).evaluate((element,name)=>{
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
     },candidate,{timeout:caps.timeout}).catch(()=>false);
     if(!matches)delete item.name;
   }));
   if(epoch!==documentEpoch||!sameScope(scope(),observed)||await protectedView())
     return {status:"SURFACE_NOT_OBSERVED"};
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
   if(!valid())return {status:"STALE_REFERENCE"};
   const selected=current.refs.get(ref);
   if(!selected)return {status:"STALE_REFERENCE"};
   if(await protectedView())return {status:"FORBIDDEN"};
   // A locator-level AI snapshot replaces Playwright's current reference
   // map with just that subtree. Refresh the same page tree so resolving one
   // reference does not invalidate its siblings.
   const tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:caps.depth,timeout:caps.timeout});
   let visited=0;
   function find(nodes){
     if(!Array.isArray(nodes))return null;
     for(const node of nodes){
       if(++visited>caps.visited)return null;
       if(!plain(node)||["iframe","document"].includes(node.role)||
          (typeof node.ref==="string"&&!internalRef.test(node.ref)))continue;
       if(node.ref===selected.ref)return node;
       const child=formFields.has(node.role)?null:find(node.children);
       if(child)return child;
     }
     return null;
   }
   const node=find(tree);
   const locator=page.locator("aria-ref="+selected.ref);
   if(await locator.count()!==1||!await locator.isVisible())return {status:"STALE_REFERENCE"};
   const element=await locator.elementHandle({timeout:caps.timeout});
   try{
     const stillCurrent=async()=>valid()&&!await protectedView()&&
       (await element.evaluate(node=>node.isConnected))===true&&valid();
     if(await element?.ownerFrame()!==page.mainFrame()||node?.ref!==selected.ref||
        node.role!==selected.role||(node.name??"")!==selected.name||
        (node.role==="link"&&linkDigest(node.url)!==selected.link)||!await stillCurrent())return {status:"STALE_REFERENCE"};
     const box=node.box;
     if(!plain(box)||!["x","y","width","height"].every(key=>Number.isFinite(box[key]))||box.width<=0||box.height<=0)
       return {status:"STALE_REFERENCE"};
     const data={...before,ref,role:node.role,...(!formFields.has(node.role)&&selected.name?{name:clean(selected.name)}:{}),
       box:{x:box.x,y:box.y,width:box.width,height:box.height},enabled:node.disabled!==true};
     const matchesLink=href=>selected.link!==null&&linkDigest(href)===selected.link;
     return useElement?await useElement({data,element,stillCurrent,matchesLink}):{status:"OK",data};
   }catch(error){
     if(!valid())return {status:"STALE_REFERENCE"};
     throw error;
   }finally{await element?.dispose();}
 }
 return Object.freeze({snapshot,resolve,invalidate});
}
