import {createHash,randomUUID} from "node:crypto";
import {extractContent,extractOverview,extractRows} from "./page_extract.mjs";
import {baselineMainDocument,credentialFields,frameVersion,isolationUnavailable,protectedBrowserView,restatedMainDocument} from "./playwright_protected_view.mjs";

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
const caps={nodes:160,visited:480,text:180,bytes:16384,depth:12,ttlMs:300000,timeout:2000};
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

// The control's own rectangle in the coordinate space credentialGeometry uses (its frame's viewport, rounded).
function ownRect(element){
 const {x,y,width,height}=element.getBoundingClientRect();
 return {x:Math.round(x),y:Math.round(y),width:Math.round(width),height:Math.round(height)};
}

function changes(previous,next){
 const before=previous.map(item=>JSON.stringify(item)),after=next.map(item=>JSON.stringify(item));
 const common=Math.min(before.length,after.length);
 let start=0,end=0;
 while(start<common&&before[start]===after[start])start++;
 while(end<common-start&&before[before.length-1-end]===after[after.length-1-end])end++;
 return {start,delete_count:before.length-start-end,items:next.slice(start,next.length-end)};
}

const stale=()=>({status:"STALE_REFERENCE"});
const stalePoint=()=>({status:"STALE_REFERENCE",data:{hint:"Reobserve the page and use a fresh viewport capture or preview."}});
const pointBinding=()=>({
 viewport:{width:innerWidth,height:innerHeight},dpr:devicePixelRatio,
 scroll:{x:scrollX,y:scrollY},documentId:performance.timeOrigin
});
const coversPoint=(box,{x,y})=>box&&box.width>0&&box.height>0&&
 x>=box.x&&y>=box.y&&x<box.x+box.width&&y<box.y+box.height;

function pointHit({x,y,selector}){
 let root=document,node,inFrame=false;
 const parent=element=>element.assignedSlot??element.parentElement??element.getRootNode().host;
 for(;;){
   node=root.elementFromPoint(x,y);
   if(!node)return {node:null,inFrame};
   for(let ancestor=node;ancestor;ancestor=parent(ancestor))
     if(ancestor.matches(selector))return {credential:true};
   if(node.shadowRoot&&root!==node.shadowRoot){
     const inner=node.shadowRoot.elementFromPoint(x,y);
     if(inner&&inner!==node){root=node.shadowRoot;continue;}
   }
   if(!node.matches("iframe,frame"))break;
   inFrame=true;
   const child=node.contentDocument;
   if(!child)break;
   const box=node.getBoundingClientRect();
   if(!box.width||!box.height||!node.offsetWidth||!node.offsetHeight)break;
   const style=node.ownerDocument.defaultView.getComputedStyle(node);
   x=(x-box.x)*node.offsetWidth/box.width-node.clientLeft-parseFloat(style.paddingLeft);
   y=(y-box.y)*node.offsetHeight/box.height-node.clientTop-parseFloat(style.paddingTop);
   if(x<0||y<0||x>=child.defaultView.innerWidth||y>=child.defaultView.innerHeight)break;
   root=child;
 }
 let control=node;
 for(let ancestor=node;ancestor;ancestor=parent(ancestor)){
   if(ancestor.matches("button,a[href],area[href],input,textarea,select,[role]")){control=ancestor;break;}
 }
 return {node,control,inFrame,
   enabled:!control.matches(":disabled")&&!control.closest('[aria-disabled="true"],[inert]')};
}

function pointIdentity({node,control},selector){
 // Opaque frames have no safe local name. For readable targets, use only
 // attributes and text that cannot inherit a credential field's value.
 if(!node||node.matches("iframe,frame"))return {};
 const role=control.getAttribute("role")?.trim().split(/\s+/u)[0]||
   (control.matches("button,input[type=button],input[type=submit],input[type=reset]")?"button":
    control.matches("a[href],area[href]")?"link":
    control.matches("input[type=checkbox]")?"checkbox":
    control.matches("input[type=radio]")?"radio":
    control.matches("input[type=range]")?"slider":
    control.matches("input,textarea")?"textbox":
    control.matches("select")?"combobox":
    control.matches("img")?"img":"generic");
 const excluded=selector+", input, textarea, select, [contenteditable], [data-secret], [role=textbox], [hidden], [aria-hidden=true]";
 const plainText=element=>{
   if(!element||element.closest(excluded)||element.querySelector(excluded)||element.shadowRoot)return "";
   const walker=element.ownerDocument.createTreeWalker(element,NodeFilter.SHOW_TEXT);
   let label="";
   for(let text=walker.nextNode();text&&label.length<360;text=walker.nextNode())
     if(!text.parentElement?.closest("script,style"))label+=" "+text.nodeValue.slice(0,360-label.length);
   return label.trim();
 };
 const labelledBy=control.getAttribute("aria-labelledby")?.trim().split(/\s+/u).filter(Boolean)??[];
 const labels=labelledBy.map(id=>plainText(control.getRootNode().getElementById(id)));
 const explicit=control.getAttribute("aria-label")||control.getAttribute("alt")||control.getAttribute("title");
 const name=labelledBy.length?(labels.every(Boolean)?labels.join(" "):""):
   explicit||Array.from(control.labels??[],plainText).filter(Boolean).join(" ")||
   (["button","link"].includes(role)?plainText(control):"");
 return {role,name};
}

const adaptiveHint="use overview, rows, content or region";
const interactiveHint="use browser_scroll if needed, observe again after scrolling, then use browser_preview and browser_act_point";
const viewportHint="use browser_scroll and observe interactive again; use browser_preview and browser_act_point for omitted controls";
const viewportCandidates='a[href], area[href], button, input:not([type=hidden]), select, textarea, summary, '+
 '[role], [tabindex], [onclick], [contenteditable]:not([contenteditable=false])';

function viewportControlSelectors(_root,{selector,credentials,scanLimit,targetLimit,budgetMs}){
 const until=performance.now()+budgetMs;
 const walker=document.createTreeWalker(document.body??document.documentElement,NodeFilter.SHOW_ELEMENT);
 const indices=new WeakMap(),siblingProgress=new WeakMap();
 function index(node){
   if(!indices.has(node)){
     const parent=node.parentElement;
     let [child,i]=siblingProgress.get(parent)??[parent.firstElementChild,1];
     while(child){
       indices.set(child,i++);
       const next=child.nextElementSibling;
       if(child===node){siblingProgress.set(parent,[next,i]);break;}
       child=next;
     }
   }
   return indices.get(node);
 }
 // A clickable element without a role (a div with a pointer cursor that a script wired) is a candidate as well, but only the
 // outermost one on the screen: the cursor is inherited, so its text and children would otherwise each become a target.
 function pointerTarget(node){
   const box=node.getBoundingClientRect();
   if(box.width<=0||box.height<=0||box.left>=innerWidth||box.top>=innerHeight||box.right<=0||box.bottom<=0)return false;
   if(getComputedStyle(node).cursor!=="pointer")return false;
   const parent=node.parentElement;
   return !parent||getComputedStyle(parent).cursor!=="pointer";
 }
 const selectors=[];
 for(let i=0;i<scanLimit&&selectors.length<targetLimit&&performance.now()<until;i++){
   const node=walker.nextNode();
   if(!node)break;
   if(!node.matches(selector)&&!pointerTarget(node))continue;
   if(node.closest(credentials))continue;
   const box=node.getBoundingClientRect();
   if(box.width<=0||box.height<=0||box.left>=innerWidth||box.top>=innerHeight||box.right<=0||box.bottom<=0)continue;
   if(!node.checkVisibility({visibilityProperty:true}))continue;
   // The locator snapshot walks its whole subtree before applying depth.
   const descendants=document.createTreeWalker(node,NodeFilter.SHOW_ALL);
   let size=0,shadow=Boolean(node.shadowRoot);
   for(let child;!shadow&&size<128&&(child=descendants.nextNode());size++)
     shadow=Boolean(child.shadowRoot);
   if(shadow||size===128)continue;
   const path=[];
   let ancestor=node;
   for(;ancestor?.parentElement&&path.length<48;ancestor=ancestor.parentElement)
     path.push(":nth-child("+index(ancestor)+")");
   if(ancestor===document.documentElement)selectors.push(":root > "+path.reverse().join(" > "));
 }
 return selectors;
}
const domNodeCount=()=>document.querySelectorAll("*").length;
const browserDiagnostics=new WeakMap();
export function browserDiagnosticsFor(page){
 return structuredClone(browserDiagnostics.get(page)??[]);
}
export function recordBrowserDiagnostic(page,event){
 let samples=browserDiagnostics.get(page);
 if(!samples)browserDiagnostics.set(page,samples=[]);
 if(samples.length===128)samples.shift();
 samples.push(event);
}

function fastElementIdentity(element,{selector,generic,link=false}){
 for(let node=element;node;node=node.assignedSlot??node.parentElement??node.getRootNode().host){
   if(node.matches(selector)||node.getAttribute("aria-hidden")==="true"||node.hasAttribute("hidden"))return null;
 }
 if(!element.isConnected)return null;
 return {tag:element.localName,...(link?{href:element.href}:{}),
   ...(generic?{
     attributes:["role","aria-label","aria-labelledby","title","tabindex","contenteditable","type","href"]
       .map(name=>name==="href"?element.hasAttribute(name):element.getAttribute(name)),
     landmarkContext:element.closest("article, aside, main, nav, section, [role=article], [role=complementary], [role=main], [role=navigation], [role=region]")!==null,
     cursor:getComputedStyle(element).cursor
   }:{})};
}

const sameMutation=(left,right)=>left&&right&&left.origin===right.origin&&left.count===right.count;

const detailArgs=(unnamed,generic,mixed)=>({selector:credentialFields,hint:unnamed&&!generic,generic,mixed,limit:caps.visited,depth:caps.depth});
const fieldArgs=candidate=>({...controlValueOptions,candidate});
const identityArgs=generic=>({selector:credentialFields,generic});

// The projection reads every candidate node through its own selector resolution, one at a time; on a page with a few
// hundred controls those independent reads, not the accessibility snapshot, are most of the observe time. The reads
// of a node do not depend on any other node, so they run ahead of the projection with bounded concurrency while the
// projection still consumes them one by one in document order. A read the projection reaches before it has started
// is left to the projection to run itself (nothing ever waits on work that will not happen), and a read that fails
// resolves to null exactly as the direct read does.
function createReadAhead(concurrency){
 const table=new Map(),queue=[];
 let next=0,running=0,stopped=false;
 const enqueue=jobs=>{
  for(const job of jobs){
   const slot={job,state:"pending",promise:null};
   let row=table.get(job.node);
   if(!row)table.set(job.node,row={});
   row[job.kind]=slot;
   queue.push(slot);
  }
 };
 const pump=()=>{
  while(!stopped&&running<concurrency){
   while(next<queue.length&&queue[next].state!=="pending")next++;
   if(next>=queue.length)return;
   const slot=queue[next++];
   slot.state="running";
   running++;
   const work=Promise.resolve().then(()=>slot.job.run()).catch(()=>null);
   slot.promise=work;
   work.then(()=>{running--;pump();});
  }
 };
 return {
  add(jobs){
   if(stopped)return;
   enqueue(jobs);
   pump();
  },
  take(node,kind){
   const slot=table.get(node)?.[kind];
   if(!slot)return undefined;
   if(slot.state==="pending"){slot.state="claimed";return undefined;}
   return slot.state==="running"?slot.promise:undefined;
  },
  stop(){stopped=true;}
 };
}

const candidateLimit=8;

export function createSemanticObserver(page,approvedFrame=null,universal=false,fileTransfer=false,
 {snapshotBudgetMs=8000,compactBudgetMs=4000,denseNodeThreshold=6000,resolveMode="auto",loginDominanceK=3,readConcurrency=12,mainStatus}={}){
 if(!Number.isInteger(readConcurrency)||readConcurrency<1||readConcurrency>32)
   throw Error("Invalid readConcurrency");
 if(!Number.isInteger(snapshotBudgetMs)||snapshotBudgetMs<1000||snapshotBudgetMs>30000)
   throw Error("Invalid snapshotBudgetMs");
 if(!Number.isInteger(compactBudgetMs)||compactBudgetMs<1000||compactBudgetMs>30000)
   throw Error("Invalid compactBudgetMs");
 if(!Number.isInteger(denseNodeThreshold)||denseNodeThreshold<500||denseNodeThreshold>200000)
   throw Error("Invalid denseNodeThreshold");
 if(!["auto","fast","snapshot"].includes(resolveMode))throw Error("Invalid resolveMode");
 const configuredMode=!universal&&resolveMode==="auto"?"snapshot":resolveMode;
 let active=null,epoch=0,documentToken=null,contentPage=null,rowPage=null,lastCause=null;
 function release(state){
   for(const {handle,pinned} of (state?.pendingRefs??state?.refs)?.values()??[])
     if(handle??pinned)void (handle??pinned).dispose().catch(()=>{});
 }
 function invalidate(){
   epoch++;
   release(active);
   lastCause="document_changed";
   active=documentToken=contentPage=rowPage=null;
 }
 // Framenavigated also fires for History API changes, including same-document
 // DP navigation. Replacing a node without navigation removes its ARIA ref.
 const main=page.mainFrame?.()??page;
 if(universal)frameVersion(page,main);
 // A main-frame event that neither loaded a document nor changed the address (a History API call that
 // restates the current address, which single-page applications make routinely) leaves every control as it
 // was, so it does not invalidate. A document load, a reload and any address change still do.
 const frameChanged=frame=>{
   if(!universal||!frame||frame===main){
     if(universal&&restatedMainDocument(page,frame))return;
     invalidate();
   }
 };
 for(const event of ["framenavigated","frameattached","framedetached"])page.on?.(event,frameChanged);
 const protectedView=(overview=false)=>protectedBrowserView(page,{approvedFrame,universal,overview,loginDominanceK,mainStatus});
 const sameScope=(left,right)=>JSON.stringify(left)===JSON.stringify(right);
 const refKey=(ref,path)=>path.join(".")+"/"+ref;
 const refLocator=(ref,frame)=>(frame===page.mainFrame?.()?page:frame).locator("aria-ref="+ref);

 const inScope=(state,scope)=>state?.documentEpoch===epoch&&sameScope(scope(),state.observed);
 const live=(state,scope)=>inScope(state,scope)&&Date.now()<state.expires;
 const sameEntry=(left,right)=>left&&right&&left.frame===right.frame&&left.version===right.version&&
   (universal||sameScope(left.path,right.path))&&left.count===right.count;
 const proofCurrent=entry=>!universal||frameVersion(page,entry.frame)===entry.version;
 const stableIsolation=(before,after,dependencies=[])=>{
   const earlier=new Map(before.entries.map(entry=>[entry.frame,entry]));
   const later=new Map(after.entries.map(entry=>[entry.frame,entry]));
   if(!universal)return earlier.size===later.size&&before.entries.every(entry=>sameEntry(entry,later.get(entry.frame)));
   // The main document must keep its proof when it holds credential fields. A child frame that changed, appeared
   // or could not be proven is never a reason to refuse the page: nothing it holds is read once its proof is gone
   // (items from it are dropped at the closing scan), and a read that depended on it is reported stale.
   const top=isolation=>isolation.entries.find(entry=>!entry.path.length);
   const [first,second]=[top(before),top(after)];
   return !!first&&!!second&&(!(first.count||second.count)||sameEntry(first,second))&&
     [...dependencies].every(entry=>sameEntry(entry,later.get(entry.frame)));
 };
 const selectionCurrent=selected=>!universal||!selected?.frame||proofCurrent(selected);
 const projectionCurrent=state=>!state.dependencies||[...state.dependencies].every(proofCurrent);
 const readBinding=async()=>{
   try{return await page.evaluate(pointBinding);}
   catch{return null;}
 };
 const readLimit=(items,start,byteLimit)=>{
   let end=start,total=1;
   while(end<items.length&&end-start<caps.nodes){
     total+=bytes(items[end])+1;
     if(total>byteLimit)break;
     end++;
   }
   return end;
 };

 function interactivePage(state,start){
   const counts={...state.counts,items:state.items.length};
   const partial=state.truncated?{reason:state.reason,hint:state.hint}:{};
   const cursor=randomUUID();
   // Allow for the largest core envelope on either the initial or cursor page.
   const envelope={...state.observed,view:state.view,revision:state.revision,
     credential_fields:counts.credential_fields,snapshot_ms:state.snapshotMs,format:"full",
     items:[],truncated:false,next_cursor:cursor,counts,...partial};
   const end=readLimit(state.items,start,caps.bytes-bytes(envelope)+2);
   const items=state.items.slice(start,end);
   for(const item of items)if(state.pendingRefs.has(item.ref))
     state.refs.set(item.ref,state.pendingRefs.get(item.ref));
   const more=end<state.items.length;
   state.cursor=more?cursor:null;
   state.next=end;
   return {items,truncated:more||state.truncated,next_cursor:state.cursor,counts,...partial};
 }

 async function observe(input,scope,mutationProbe){
   const {view,cursor,revision,ref,offset,table,row_cursor,limit,links}=input;
   if(view==="target")return locate(input.target,scope);
   if((view==="compact"||view==="interactive")&&cursor===undefined)
     return snapshot(input,scope,mutationProbe);
   const context={observed:scope(),documentEpoch:epoch,expires:Date.now()+caps.ttlMs};
   const isolation=await protectedView(view==="overview");
   if(isolation.denial)return isolation.denial;
   const finish=async(dependencies)=>{
     const after=await protectedView(view==="overview");
     if(after.denial)return after.denial;
     if(!inScope(context,scope))return {status:"SURFACE_NOT_OBSERVED"};
     if(!stableIsolation(isolation,after))return isolationUnavailable();
     if(!stableIsolation(isolation,after,dependencies))return stale();
     return null;
   };
   const counts={credential_fields:isolation.count};
   const shown={...context.observed,view};
   if(view==="interactive"||view==="compact"){
     const state=active;
     if(!live(state,scope)||state.view!==view||state.cursor!==cursor)return stale();
     const mark=await mutationProbe?.();
     if(mark&&!sameMutation(mark,state.mark))return stale();
     if(!projectionCurrent(state)||!stableIsolation(state.isolation,isolation,state.dependencies))return stale();
     if(mark&&!sameMutation(mark,await mutationProbe()))return stale();
     const denial=await finish(state.dependencies);
     if(denial)return denial;
     if(!live(state,scope)||!projectionCurrent(state))return stale();
     return {status:"OK",data:{...shown,revision:state.revision,credential_fields:isolation.count,
       ...interactivePage(state,state.next)}};
   }
   if(view==="overview"){
     const data=await extractOverview(page);
     const denial=await finish();
     if(denial)return denial;
     const {origin}=new URL(page.url());
     const result={...shown,...data,origin,document_epoch:documentToken??=randomUUID(),
       counts:{...data.counts,...counts},next_cursor:null};
     // Keep the overview small even on pages with many long labels.
     for(const list of [result.scroll_containers,result.headings,result.landmarks]){
       while(list.length&&bytes(result)>2048){
         result.truncated=true;
         list.pop();
       }
     }
     return {status:"OK",data:result};
   }
   if(view==="rows"){
     const previous=rowPage;
     const index=table??(row_cursor===undefined?0:previous?.table);
     if(row_cursor!==undefined&&(!live(previous,scope)||previous.cursor!==row_cursor||previous.table!==index))return stale();
     const mark=await mutationProbe?.();
     if(row_cursor!==undefined&&mark&&!sameMutation(mark,previous.mark))return stale();
     const result=await extractRows(page,{table:index,cursor:row_cursor===undefined?0:previous.next,limit});
     const afterMark=await mutationProbe?.();
     const denial=await finish();
     if(denial)return denial;
     if(row_cursor!==undefined&&!live(previous,scope)||mark&&!sameMutation(mark,afterMark))return stale();
     if(result.status!=="OK")return row_cursor===undefined?result:stale();
     const {status,cursor:_position,next_cursor:next,...data}=result;
     const token=next===null?null:randomUUID();
     rowPage={...context,cursor:token,next,table:index,mark};
     return {status,data:{...shown,...data,row_cursor:token,truncated:!data.complete,
       counts:{...counts,tables:data.tables,rows:data.total_rows}}};
   }
   const region=view==="region";
   const previous=contentPage;
   let source=null,target=page;
   if(region){
     const state=active,selected=state?.refs.get(ref);
     if(!live(state,scope)||state.revision!==revision||!selected?.path)return stale();
     source={state,selected};
   }else if(revision!==undefined){
     if(!live(previous,scope)||revision!==previous.revision)return stale();
     source=previous.source;
   }
   const sourceCurrent=()=>!source||active===source.state&&live(source.state,scope)&&selectionCurrent(source.selected);
   if(source){
     if(!sourceCurrent())return stale();
     target=refLocator(source.selected.ref,source.selected.frame);
     if(await target.count()!==1||!await target.isVisible())return stale();
   }
   const continuing=!region&&revision!==undefined;
   let result;
   try{
     // The initial region view retains its existing link projection.
     result=await extractContent(target,{offset,revision:continuing?previous.digest:null,scoped:!!source,links:region||links});
   }catch(error){
     if(!source)throw error;
     result=stale();
   }
   const denial=await finish();
   if(denial)return denial;
   if(result.status!=="OK"||!sourceCurrent()||continuing&&!live(previous,scope))return stale();
   const {status,revision:digest,next_offset,total_chars,links_truncated,...data}=result;
   const contentRevision=continuing?revision:randomUUID();
   if(!continuing)contentPage={...context,revision:contentRevision,digest,source};
   return {status,data:{...shown,...data,revision:contentRevision,next_offset,total_chars,
     ...(!region&&links_truncated!==undefined?{links_truncated}:{}),
     truncated:!data.complete||!!links_truncated,counts:{...counts,characters:total_chars}}};
 }


 // Target-specific observation. One control is named by role, exact accessible name, frame and, when the page needs
 // it, a named container, and the whole of that scope is searched, so the answer does not depend on how large the
 // page is or on whether a full observation would have been cut off. Exactly one match becomes an ordinary reference
 // (the same kind a dense projection retains: it pins the element and is proven again at action time, including that
 // the role and name are still unique). None, or a scope that cannot be proven, returns nothing to act on; several
 // return a few distinguishable candidates, each of which is a reference too. Nothing is ever chosen among matches.
 async function locate({role,name,frame:framePath=[],within=null},scope){
   if(universal)baselineMainDocument(page);
   const previous=active;
   active=null;
   lastCause="superseded";
   release(previous);
   const revision=randomUUID(),observed=scope(),documentEpoch=epoch;
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   const {entries,count}=isolation;
   const current=()=>epoch===documentEpoch&&sameScope(scope(),observed);
   // A page that does not answer must not hold the observation: every read is bounded like the projection reads.
   const bounded=work=>{
     let timer;
     return Promise.race([work,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),caps.timeout);})])
       .finally(()=>clearTimeout(timer));
   };
   const refuse=(status,reason,matches=0,candidates=null)=>({status,data:{reason,revision,matches,
     ...(candidates?.length?{candidates}:{})}});
   const entry=entries.find(candidate=>sameScope(candidate.path,framePath));
   if(!entry||!proofCurrent(entry))return refuse("TARGET_NOT_FOUND","frame_unavailable");
   let base=entry.frame;
   if(within){
     const container=entry.frame.getByRole(within.role,{name:within.name,exact:true});
     const found=await bounded(container.count());
     if(found!==1)return refuse(found?"TARGET_AMBIGUOUS":"TARGET_NOT_FOUND",found?"scope_ambiguous":"scope_not_found",found);
     base=container;
   }
   const locator=base.getByRole(role,{name,exact:true});
   const total=await bounded(locator.count());
   if(!total)return refuse("TARGET_NOT_FOUND","no_match");
   let boxes;
   try{boxes=entry.count?await bounded(entry.locator.evaluateAll(credentialGeometry,caps.nodes)):[];}
   catch{return isolationUnavailable();}
   const items=[],refs=new Map();
   const discard=result=>{
     release({refs});
     return result;
   };
   try{
   for(let index=0;index<Math.min(total,candidateLimit);index++){
     const one=total===1?locator:locator.nth(index);
     const handle=await one.elementHandle({timeout:caps.timeout}).catch(()=>null);
     let retained=false;
     try{
       if(!handle)continue;
       // Null for a credential field, anything inside one, and anything hidden: those are never offered.
       const identity=await bounded(handle.evaluate(fastElementIdentity,{selector:credentialFields,generic:false,link:role==="link"}))
         .catch(()=>null);
       if(!identity)continue;
       const box=geometry(await handle.boundingBox({timeout:caps.timeout}).catch(()=>null));
       // The credential rectangles are in the frame's own viewport, so the control is compared in that same space.
       const own=boxes.length?await bounded(handle.evaluate(ownRect)).catch(()=>null):null;
       if(!box||boxes.length&&(!own||boxes.some(credential=>sameBox(own,credential))))continue;
       const detail=boxes.length?await bounded(handle.evaluate(readProjection,detailArgs(false,false,true))).catch(()=>null):null;
       if(detail?.credential||boxes.length&&!detail)continue;
       // The caller supplies the name, and it was matched exactly: a name that comes from a credential field would
       // confirm a guess at its value, so such a control is never offered.
       if(boxes.length&&!detail?.safeName)continue;
       const field=formFields.has(role)?await bounded(handle.evaluate(readControl,fieldArgs(name))).catch(()=>null):null;
       const shownName=!formFields.has(role)||field?.name?clean(name):"";
       const enabled=await bounded(handle.isEnabled()).catch(()=>true);
       const ref=randomUUID();
       items.push({role,depth:0,...frameField(entry.path),...(shownName?{name:shownName}:{}),box,
         ...(field?.value!=null?{value:clean(field.value)}:{}),...(enabled?{}:{disabled:true}),ref});
       refs.set(ref,{ref:"t"+index,frame:entry.frame,path:entry.path,version:entry.version,role,nameDigest:digest(name),
         link:role==="link"?linkDigest(identity.href):null,clickable:false,name:shownName,identity:{tag:identity.tag},
         pinned:handle,locator:one,expectedName:name});
       retained=true;
     }finally{if(handle&&!retained)void handle.dispose().catch(()=>{});}
   }
   const after=await protectedView();
   if(after.denial)return discard(after.denial);
   if(!current())return discard({status:"SURFACE_NOT_OBSERVED"});
   if(!stableIsolation(isolation,after))return discard(isolationUnavailable());
   // The frame that was searched is the frame that is still there, with the same document.
   if(!sameEntry(entry,after.entries.find(candidate=>candidate.frame===entry.frame)))return discard(isolationUnavailable());
   }catch(error){release({refs});throw error;}
   if(!items.length)return discard(refuse("TARGET_NOT_FOUND","no_match"));
   active={revision,observed,documentEpoch,refs,view:"target",items,frameRefs:new Map(),snapshotMs:0,depthLimit:0,visitLimit:0,
     dependencies:new Set([entry]),pointFrames:null,binding:null,expires:Date.now()+caps.ttlMs};
   if(total>1){
     return {status:"TARGET_AMBIGUOUS",data:{reason:"multiple_matches",revision,matches:items.length,candidates:items}};
   }
   return {status:"OK",data:{...observed,revision,view:"target",items,truncated:false,next_cursor:null,matches:1,
     counts:{items:1,credential_fields:count},credential_fields:count}};
 }

 async function snapshot({view,since},scope,mutationProbe){
   if(universal)baselineMainDocument(page);
   const previous=active;
   active=null;
   lastCause="superseded";
   release(previous);
   const revision=randomUUID(),observed=scope(),documentEpoch=epoch;
   // Interactive and compact both continue with next_cursor. Only interactive has the viewport-scoped answer for dense pages.
   const paged=universal&&(view==="interactive"||view==="compact");
   const viewportScoped=paged&&view==="interactive";
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   const {entries,count}=isolation;
   const pointFrames=universal?new Map(entries.map(({frame,version})=>[frame,version])):null;
   const binding=await readBinding();
   const comparable=previous?.items&&previous.revision===since&&previous.view===view&&previous.documentEpoch===documentEpoch&&
     Date.now()<previous.expires&&sameScope(previous.observed,observed)&&projectionCurrent(previous);
   const priorRefs=new Map(comparable?[...previous.refs].filter(([,value])=>value.path&&selectionCurrent(value))
     .map(([ref,value])=>[refKey(value.ref,value.path),{...value,opaque:ref}]):[]);
   const current=()=>epoch===documentEpoch&&sameScope(scope(),observed);
   const counts=universal?{dom_nodes:await page.evaluate(domNodeCount),credential_fields:count}:null;
   let snapshotMs=0;
   const fallback=async reason=>{
     recordBrowserDiagnostic(page,{snapshot_ms:snapshotMs});
     const sameBinding=sameScope(binding,await readBinding());
     const after=await protectedView();
     if(after.denial)return after.denial;
     if(!current())return {status:"SURFACE_NOT_OBSERVED"};
     if(!stableIsolation(isolation,after))return isolationUnavailable();
     if(current()&&sameBinding)
       active={revision,observed,documentEpoch,refs:new Map(),view,binding,pointFrames,expires:Date.now()+caps.ttlMs};
     return {status:"OK",data:{...observed,revision,view,items:[],truncated:true,reason,counts,
       credential_fields:count,next_cursor:null,hint:viewportScoped?interactiveHint:adaptiveHint,snapshot_ms:snapshotMs,
       ...(since===undefined?{}:{format:"full"})}};
   };
   const dense=counts&&counts.dom_nodes>denseNodeThreshold;
   if(dense&&!viewportScoped)return fallback("dense_page");
   const depthLimit=paged?24:caps.depth;
   const visitLimit=paged?6000:caps.visited;
   const mark=paged?await mutationProbe?.():null;
   const started=performance.now();
   // A compact answer is the first look at a page: keep it quick even when interactive reads may use the whole budget.
   const projectionBudgetMs=view==="compact"?Math.min(snapshotBudgetMs,compactBudgetMs):snapshotBudgetMs;
   // The compact budget bounds the projection only; the accessibility snapshot has its own limit (snapshotBudgetMs).
   let projectionStarted=started;
   const remaining=()=>Math.max(1,Math.floor(projectionBudgetMs-(performance.now()-projectionStarted)));
   const projectionTimeout=()=>paged?Math.min(remaining(),caps.timeout):caps.timeout;
   let tree,viewportSelectors;
   try{
     if(dense){
       viewportSelectors=await page.locator("html").evaluate(viewportControlSelectors,
         {selector:viewportCandidates,credentials:credentialFields,scanLimit:20000,targetLimit:caps.nodes,
           budgetMs:Math.min(250,remaining())},{timeout:remaining()});
       if(!Array.isArray(viewportSelectors))return fallback("dense_page");
     }else tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:depthLimit,
       timeout:universal?snapshotBudgetMs:caps.timeout});
   }catch(error){
     if(!universal||error?.name!=="TimeoutError")throw error;
     snapshotMs=Math.ceil(performance.now()-started);
     return fallback("snapshot_budget");
   }
   snapshotMs=Math.ceil(performance.now()-started);
   if(universal&&snapshotMs>snapshotBudgetMs)return fallback("snapshot_budget");
   if(view==="compact")projectionStarted=performance.now();
   recordBrowserDiagnostic(page,{snapshot_ms:snapshotMs});
   if(!dense&&!Array.isArray(tree))return {status:"BROWSER_UNAVAILABLE"};
   if(!current())return {status:"SURFACE_NOT_OBSERVED"};
   const items=[],refs=new Map(),seen=new Set(),generics=[];
   let visited=0,total=0,truncated=Boolean(dense),reason=dense?"viewport_scope":"projection_limit";
   const append=(item,selected=null)=>{
     const size=bytes(item)+1;
     if(!paged&&(items.length>=caps.nodes||total+size>caps.bytes)){truncated=true;return false;}
     total+=size;
     items.push(item);
     if(selected)refs.set(item.ref,selected);
     return true;
   };
   const byFrame=new Map(entries.map(entry=>[entry.frame,entry]));
   const itemEntries=new Map();
   try{
     await Promise.all(entries.map(async entry=>{
       entry.boxes=entry.count?await entry.locator.evaluateAll(credentialGeometry,caps.nodes):[];
     }));
   }catch{return isolationUnavailable();}
   for(const entry of entries){
     const {path,boxes,count:fieldCount}=entry;
     if(fieldCount>boxes.length)truncated=true;
     for(const box of boxes){
       const bounds=geometry(box);
       if(bounds){
         const item={role:"textbox",credential:true,box:bounds,...frameField(path)};
         if(!append(item))break;
         itemEntries.set(item,entry);
       }
     }
   }
   let exhausted=false,frameUnavailable=false,ahead=null;
   const frameRefs=new Map();
   const directRead=async(locator,fn,arg)=>{
     try{return await locator.evaluate?.(fn,arg,{timeout:projectionTimeout()});}catch{return null;}
   };
   const resolveFrame=async(ref,frame)=>{
     const owner=await refLocator(ref,frame).elementHandle({timeout:projectionTimeout()}).catch(()=>null);
     const child=await owner?.contentFrame().catch(()=>null);
     await owner?.dispose();
     return byFrame.get(child);
   };
   const frameWithin=(target,path)=>target.path.length===path.length+1&&path.every((index,i)=>target.path[i]===index);
   // What the projection will do with a node, decided once for the loop and for the read-ahead collector.
   const nodePlan=(node,validRef)=>{
     const {role}=node;
     const generic=universal&&role==="generic"&&node.cursor==="pointer"&&validRef;
     const actionable=interactive.has(role)||generic;
     const form=formFields.has(role),box=geometry(node.box);
     const rawName=typeof node.name==="string"?node.name:"";
     const eligible=validRef&&box&&rawName.length<=512&&(actionable||captureRoles.has(role));
     return {generic,actionable,form,box,rawName,eligible};
   };
   // Over-approximates the reads the projection of the top document will make (it ignores the seen set and leaves
   // frame subtrees to direct reads); an unneeded read costs one call, a missed one just runs directly.
   const collectReads=(nodes,entry,jobs=[],budget={left:visitLimit})=>{
     if(!Array.isArray(nodes))return jobs;
     const {path,frame,boxes}=entry;
     for(const node of nodes){
       if(!plain(node))continue;
       if(budget.left--<=0)break;
       const {role,ref}=node,validRef=typeof ref==="string"&&internalRef.test(ref);
       if(typeof ref==="string"&&!validRef)continue;
       if(role==="iframe"){
         // The owner element and its child frame resolve concurrently with everything else; once known, the reads of
         // that frame's subtree are queued too. The projection checks the frame again when it reaches the node.
         if((universal||approvedFrame&&!path.length)&&validRef&&Array.isArray(node.children)){
           const owner=node;
           jobs.push({node,kind:"frame",run:async()=>{
             const target=await resolveFrame(ref,frame)??null;
             if(target&&frameWithin(target,path))ahead?.add(collectReads(owner.children,target,[],budget));
             return target;
           }});
         }
         continue;
       }
       if(role==="document"){
         if(path.length)collectReads(node.children,entry,jobs,budget);
         continue;
       }
       if(boxes.some(box=>sameBox(node.box,box)))continue;
       const {generic,actionable,form,rawName,eligible}=nodePlan(node,validRef);
       if(validRef&&(generic||roles.has(role))&&(view!=="interactive"||actionable)){
         const locator=refLocator(ref,frame),unnamed=actionable&&!rawName;
         if(generic||unnamed||boxes.length)
           jobs.push({node,kind:"detail",run:()=>directRead(locator,readProjection,detailArgs(unnamed,generic,boxes.length>0))});
         if(form)jobs.push({node,kind:"field",run:()=>directRead(locator,readControl,fieldArgs(rawName))});
         if(eligible&&configuredMode!=="snapshot")
           jobs.push({node,kind:"identity",run:()=>directRead(locator,fastElementIdentity,identityArgs(generic))});
       }
       if(!form)collectReads(node.children,entry,jobs,budget);
     }
     return jobs;
   };
   const resolveControl=async(locator,selector)=>{
     const handle=await locator.elementHandle({timeout:projectionTimeout()}).catch(()=>null);
     if(!handle)return null;
     const same=await handle.evaluate((element,path)=>element.matches(path),selector).catch(()=>false);
     if(!same)void handle.dispose().catch(()=>{});
     return same?handle:null;
   };
   async function project(nodes,entry,depth=0,viewportLocator=null,viewportSelector=null){
     if(!Array.isArray(nodes))return;
     for(const node of nodes){
       if(!plain(node))continue;
       if(paged&&remaining()===1){reason="snapshot_budget";truncated=exhausted=true;return;}
       if(++visited>visitLimit||!paged&&items.length>=caps.nodes){
         if(paged&&!dense)reason="projection_node_limit";
         truncated=exhausted=true;
         return;
       }
       const {role,ref}=node,{path,frame,boxes}=entry;
       const validRef=typeof ref==="string"&&internalRef.test(ref);
       if(typeof ref==="string"&&!validRef)continue;
       if(depth>=depthLimit){
         if(paged&&!dense&&reason==="projection_limit")reason="projection_depth_limit";
         truncated=true;
       }
       if(role==="iframe"){
         if((universal||approvedFrame&&!path.length)&&validRef&&Array.isArray(node.children)){
           const early=ahead?.take(node,"frame");
           const target=early!==undefined?await early:await resolveFrame(ref,frame);
           if(!target||!frameWithin(target,path)){
             if(!universal){frameUnavailable=true;return;}
             continue;
           }
           if(!proofCurrent(target))continue;
           frameRefs.set(refKey(ref,path),target);
           await project(node.children,target,depth+1);
         }
       }else if(role==="document"){
         if(path.length)await project(node.children,entry,depth);
       }else if(!boxes.some(box=>sameBox(node.box,box))){
         const key=refKey(ref,path);
         const {generic,actionable,form,box,rawName,eligible}=nodePlan(node,validRef);
         const candidate=eligible&&!seen.has(key);
         if((generic||roles.has(role))&&(view!=="interactive"||actionable)){
           const ariaLocator=validRef?refLocator(ref,frame):null;
           const locator=ariaLocator;
           // A selector resolution on a dense document costs tens of milliseconds, a read on a resolved
           // element handle almost nothing. The dense viewport projection therefore resolves each node once
           // and reads it through that handle, which is also the handle a retained reference pins. The
           // bound keeps a busy page from holding the projection beyond its own timeout.
           // The reference alone finds the element at a fixed cost; intersecting it with the control's selector costs more
           // the larger the document is. The element found is then checked against that selector, so it is still the control
           // the snapshot was taken of and not one of its descendants.
           const handle=viewportLocator&&locator?await resolveControl(locator,viewportSelector):null;
           let retained=false;
           let budgetCut=false;
           const readOnce=async(fn,arg,kind)=>{
             if(!viewportLocator){
               const early=ahead?.take(node,kind);
               if(early)return await early;
               return await directRead(locator,fn,arg);
             }
             if(!handle)return null;
             let timer;
             try{
               return await Promise.race([handle.evaluate(fn,arg),
                 new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),projectionTimeout());})]);
             }catch{return null;}finally{clearTimeout(timer);}
           };
           // A read that came back empty because the projection budget ran out is not an unreadable element: the item
           // would be returned without its name, value or identity, so it is left for the next observation instead.
           const read=async(fn,arg,kind)=>{
             const value=await readOnce(fn,arg,kind);
             if(value==null&&paged&&remaining()===1)budgetCut=true;
             return value;
           };
           const cut=()=>{reason="snapshot_budget";truncated=exhausted=true;};
           try{
           const unnamed=actionable&&!rawName;
           const detail=locator&&(generic||unnamed||boxes.length)?
             await read(readProjection,detailArgs(unnamed,generic,boxes.length>0),"detail"):null;
           if(budgetCut){cut();return;}
           if(detail?.credential||locator&&boxes.length&&!detail)continue;
           const field=locator&&form?await read(readControl,fieldArgs(rawName),"field"):null;
           if(budgetCut){cut();return;}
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
             const identity=(dense||configuredMode!=="snapshot")?
               await read(fastElementIdentity,identityArgs(generic),"identity"):null;
             if(budgetCut){cut();return;}
             const pinned=viewportLocator&&identity?handle:null;
             if(viewportLocator&&!pinned)continue;
             if(pinned)retained=true;
             selected={ref,frame,path,version:entry.version,role,nameDigest,link,clickable:generic,name,identity,
               ...(pinned?{pinned,locator:viewportLocator}:{}),
               ...(identity&&safeRaw?{expectedName:rawName}:{}),
               ...(identity&&generic?{textDigest:digest(text)}:{})};
             seen.add(key);
           }
           if(generic){
             if(detail?.truncated)truncated=true;
             if(selected)generics.push({item,selected});
           }else if(!append(item,selected)){exhausted=true;return;}
           else itemEntries.set(item,entry);
           }finally{if(handle&&!retained)void handle.dispose().catch(()=>{});}
         }
         if(!form&&!viewportLocator)await project(node.children,entry,depth+1);
       }
       if(exhausted||frameUnavailable)return;
     }
   }
   const top=entries.find(entry=>!entry.path.length);
   if(dense){
     for(const selector of viewportSelectors){
       if(remaining()===1){reason="snapshot_budget";break;}
       const locator=page.locator(selector);
       const nodes=await locator.ariaSnapshotJSON({mode:"ai",boxes:true,depth:1,timeout:projectionTimeout()})
         .catch(()=>[]);
       await project(nodes,top,0,locator,selector);
       if(exhausted)break;
     }
     snapshotMs=Math.ceil(performance.now()-started);
     recordBrowserDiagnostic(page,{snapshot_ms:snapshotMs});
   }else{
     if(universal&&readConcurrency>1){
       ahead=createReadAhead(readConcurrency);
       ahead.add(collectReads(tree,top));
     }
     try{await project(tree,top);}finally{ahead?.stop();}
   }
   if(frameUnavailable)return isolationUnavailable();
   // Prefer smaller and deeper targets when the remaining item budget is tight.
   const area=({item:{box}})=>box.width*box.height;
   generics.sort((left,right)=>area(left)-area(right)||right.item.depth-left.item.depth);
   const nativeCount=items.length;
   for(const {item,selected} of generics){
     if(!append(item,selected))break;
     itemEntries.set(item,byFrame.get(selected.frame));
   }
   // Which of them fit is decided above; where they are listed follows the screen, so a toolbar at the top is read before the
   // controls under it instead of after all of them. A clickable element goes before the first native control that is lower on
   // the screen; the native controls keep their order, and clickable elements that land at the same place keep the order above.
   if(items.length>nativeCount){
     const placed=items.splice(nativeCount);
     const lead=items.findIndex(item=>!item.credential);
     const natives=items.splice(lead===-1?items.length:lead);
     const lower=(item,other)=>{
       const row=Math.floor(item.box.y/16),otherRow=Math.floor(other.box.y/16);
       return row<otherRow||row===otherRow&&item.box.x<other.box.x;
     };
     const anchored=placed.map(item=>{
       const at=natives.findIndex(native=>lower(item,native));
       return {item,at:at===-1?natives.length:at};
     }).sort((left,right)=>left.at-right.at);
     let next=0;
     natives.forEach((native,index)=>{
       while(next<anchored.length&&anchored[next].at<=index)items.push(anchored[next++].item);
       items.push(native);
     });
     while(next<anchored.length)items.push(anchored[next++].item);
   }
   const discard=result=>{
     release({refs});
     return result;
   };
   if(!universal){
     const after=await protectedView();
     if(after.denial)return discard(after.denial);
     if(!current())return discard({status:"SURFACE_NOT_OBSERVED"});
     if(!entries.every(entry=>after.entries.some(candidate=>sameEntry(entry,candidate))))
       return discard(isolationUnavailable());
   }
   if(fileTransfer&&!truncated){
     const inputs=page.locator('input[type="file"]');
     const count=Math.min(16,await inputs.count());
     for(let index=0;index<count;index++){
       if(!paged&&items.length>=caps.nodes){truncated=true;break;}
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
       if(!paged&&total>caps.bytes){await handle.dispose();truncated=true;break;}
       items.push(item);
       refs.set(ref,{handle,name});
     }
     if(!universal){
       const verified=await protectedView();
       if(verified.denial)return discard(verified.denial);
       if(!current())return discard({status:"SURFACE_NOT_OBSERVED"});
     }
   }
   const sameBinding=sameScope(binding,await readBinding());
   if(universal){
     const after=await protectedView();
     if(after.denial)return discard(after.denial);
     if(!current())return discard({status:"SURFACE_NOT_OBSERVED"});
     if(!stableIsolation(isolation,after))return discard(isolationUnavailable());
     // A credential-free frame can disappear or change while projecting.
     // Retain only items backed by the same document in both scans. Frame
     // paths in the response describe the original projection.
     const verified=new Map(after.entries.map(entry=>[entry.frame,entry]));
     let retained=0;
     for(const item of items){
       const entry=itemEntries.get(item);
       if(entry&&!sameEntry(entry,verified.get(entry.frame))){
         const selected=refs.get(item.ref);
         if(selected?.pinned)void selected.pinned.dispose().catch(()=>{});
         refs.delete(item.ref);
         itemEntries.delete(item);
         truncated=true;
       }else items[retained++]=item;
     }
     items.length=retained;
   }
   if(!current())return discard({status:"SURFACE_NOT_OBSERVED"});
   const dependencies=universal?new Set(itemEntries.values()):null;
   const state={revision,observed,documentEpoch,refs,view,items,frameRefs,snapshotMs,domNodes:counts?.dom_nodes,
     depthLimit,visitLimit,dependencies,pointFrames,binding:sameBinding?binding:null,expires:Date.now()+caps.ttlMs};
   let pageData={items,truncated};
   if(paged){
     state.pendingRefs=new Map(refs);
     refs.clear();
     Object.assign(state,{counts,truncated,reason,hint:dense?viewportHint:viewportScoped?interactiveHint:adaptiveHint,mark,isolation});
     pageData=interactivePage(state,0);
   }else if(universal){
     Object.assign(pageData,{counts:{...counts,items:items.length},next_cursor:null,
       ...(truncated?{reason:"projection_limit",hint:adaptiveHint}:{})});
   }
   active=state;
   const data={...observed,revision,view,...pageData,credential_fields:count,
     ...(universal?{snapshot_ms:snapshotMs}:{})};
   if(comparable){
     const {items:visible,...metadata}=data;
     const delta={...metadata,format:"delta",base_revision:since,...changes(previous.firstItems??previous.items,visible)};
     state.firstItems=visible;
     if(bytes(delta)<bytes(data))return {status:"OK",data:delta};
   }
   state.firstItems=pageData.items;
   return {status:"OK",data:since===undefined?data:{...data,format:"full"}};
 }

 async function resolve(input,scope,useElement=null){
   const started=performance.now();
   let mode=configuredMode==="auto"?"snapshot":configuredMode;
   try{
     return await resolveCurrent(input,scope,useElement,async (current,selected)=>{
       if(selected.pinned)mode="fast";
       else if(configuredMode==="auto"){
         const nodes=await page.evaluate(domNodeCount);
         const estimatedMs=current.snapshotMs*Math.max(1,nodes/Math.max(1,current.domNodes));
         if(nodes>=denseNodeThreshold||estimatedMs>=Math.min(snapshotBudgetMs,caps.timeout))mode="fast";
       }
       return mode;
     });
   }finally{
     recordBrowserDiagnostic(page,{resolve_ms:Math.ceil(performance.now()-started),resolve_mode:mode});
   }
 }

 async function resolveFast(selected,verified,valid){
   const locator=selected.locator??refLocator(selected.ref,selected.frame);
   if(!selected.identity||selected.expectedName===undefined)return null;
   // Not exactly one visible match: the observed element is no longer there (replaced, removed or hidden).
   if(await locator.count()!==1||!await locator.isVisible())return {gone:true};
   const element=await locator.elementHandle({timeout:caps.timeout}).catch(()=>null);
   if(!element)return null;
   const frame=await element.ownerFrame().catch(()=>null);
   const sameElement=async()=>{
     if(!valid()||await locator.count()!==1||!await locator.isVisible())return false;
     const matches=await locator.evaluate((node,{pinned,target})=>node===target&&(!pinned||node===pinned),
       {pinned:selected.pinned,target:element},{timeout:caps.timeout});
     if(!matches)return false;
     const identity=await element.evaluate(fastElementIdentity,{
       selector:credentialFields,generic:selected.clickable,link:selected.role==="link"
     });
     if(!identity||identity.tag!==selected.identity.tag||
        selected.role==="link"&&(selected.link===null||linkDigest(identity.href)!==selected.link))return false;
     if(selected.clickable){
       if(identity.cursor!=="pointer"||identity.landmarkContext!==selected.identity.landmarkContext||
          !sameScope(identity.attributes,selected.identity.attributes))return false;
       const detail=await element.evaluate(readProjection,{selector:credentialFields,generic:true,
         mixed:true,limit:caps.visited,depth:caps.depth});
       return detail.safeName&&digest(clean(detail.text))===selected.textDigest;
     }
     // Use the same role and accessible-name implementation as the projection.
     // Start at the parent to keep role queries bounded on large tables.
     const parent=locator.locator("xpath=..");
     const root=await parent.count()===1?parent:(selected.path.length?frame:page);
     return await locator.and(root.getByRole(selected.role,{name:selected.expectedName,exact:true})).count()===1;
   };
   const stillCurrent=async()=>valid()&&!(await protectedView()).denial&&
     await sameElement().catch(()=>false)&&valid();
   try{
     if(frame===selected.frame&&verified.entries.some(entry=>entry.frame===frame&&(universal||sameScope(entry.path,selected.path)))&&
        await stillCurrent())return {element,frame,locator,stillCurrent};
   }catch(error){
     await element.dispose();
     throw error;
   }
   await element.dispose();
   return null;
 }

 async function resolveCurrent({revision,ref},scope,useElement,selectMode){
   const current=active,before=scope();
   const selected=current?.refs.get(ref);
   const valid=()=>active===current&&selectionCurrent(selected)&&current?.revision===revision&&Date.now()<current.expires&&
     epoch===current.documentEpoch&&sameScope(scope(),current.observed)&&sameScope(before,current.observed);
   // A stale reference says why, from a fixed vocabulary, so a real run can tell an expired lifetime, a new
   // document or a replaced target apart instead of reporting one undifferentiated failure.
   const gone=()=>({status:"STALE_REFERENCE",data:{reason:valid()?"element_gone":staleReason()}});
   const staleReason=()=>!current?(lastCause??"not_observed"):current.revision!==revision?"superseded":
     Date.now()>=current.expires?"expired":epoch!==current.documentEpoch?"document_changed":
     !sameScope(scope(),current.observed)||!sameScope(before,current.observed)?"scope_changed":
     !selected?"unknown_reference":!selectionCurrent(selected)?"frame_changed":"element_changed";
   const staleNow=()=>({status:"STALE_REFERENCE",data:{reason:staleReason()}});
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   if(!valid()||!selected)return staleNow();
   if(selected.handle){
     const element=selected.handle;
     const stillCurrent=async()=>valid()&&!(await protectedView()).denial&&
       await element.evaluate((node,selector)=>node.isConnected&&node.matches('input[type="file"]')&&
         !node.closest(selector),credentialFields).catch(()=>false)&&valid();
     if(!await stillCurrent())return staleNow();
     const enabled=await element.isEnabled();
     const data={...before,ref,role:"file",...(selected.name?{name:selected.name}:{}),enabled};
     return useElement?useElement({data,element,frame:page.mainFrame(),stillCurrent}):{status:"OK",data};
   }
   if(await selectMode(current,selected)==="fast"){
     const target=await resolveFast(selected,isolation,valid);
     if(target?.gone)return gone();
     if(!target)return staleNow();
     const {element,stillCurrent}=target;
     try{
       const box=geometry(await element.boundingBox({timeout:caps.timeout}));
       if(!box||!await stillCurrent())return staleNow();
       const {role,name,clickable,path}=selected;
       const data={...before,ref,role,...frameField(path),...(clickable?{clickable:true}:{}),
         ...(!formFields.has(role)&&name?{name}:{}),box,enabled:await element.isEnabled(),
         ...(!clickable&&!interactive.has(role)?{capture_only:true}:{})};
       const matchesLink=href=>selected.link!==null&&linkDigest(href)===selected.link;
       if(useElement)return await useElement({...target,data,matchesLink});
       if(formFields.has(role)){
         const detail=await element.evaluate(readControl,controlValueOptions).catch(()=>null);
         if(!await stillCurrent())return staleNow();
         if(detail?.value!=null)data.value=clean(detail.value);
       }
       return {status:"OK",data};
     }finally{await element.dispose();}
   }
   // A locator-level AI snapshot replaces Playwright's current reference
   // map with just that subtree. Refresh the same page tree so resolving one
   // reference does not invalidate its siblings.
   const tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:current.depthLimit,timeout:caps.timeout});
   let visited=0;
   function find(nodes,path=[]){
     if(!Array.isArray(nodes))return null;
     for(const node of nodes){
       if(++visited>current.visitLimit)return null;
       if(!plain(node)||(typeof node.ref==="string"&&!internalRef.test(node.ref)))continue;
       if(node.role==="iframe"){
         const target=current.frameRefs.get(refKey(node.ref,path));
         const next=target?.path;
         if(next&&proofCurrent(target)&&next.every((index,i)=>selected.path[i]===index)){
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
   if(!node||!valid())return gone();
   const locator=refLocator(selected.ref,selected.frame);
   if(await locator.count()!==1||!await locator.isVisible())return gone();
   const element=await locator.elementHandle({timeout:caps.timeout});
   try{
     const stillCurrent=async()=>valid()&&!(await protectedView()).denial&&
       await element.evaluate((node,selector)=>node.isConnected&&!node.closest?.(selector),credentialFields)&&valid();
     const frame=await element?.ownerFrame();
     const expectedFrame=frame===selected.frame&&verified.entries.some(entry=>
       entry.frame===frame&&(universal||sameScope(entry.path,selected.path)));
     if(!expectedFrame||node.role!==selected.role||digest(node.name??"")!==selected.nameDigest||
        (node.role==="link"&&linkDigest(node.url)!==selected.link)||!await stillCurrent())return staleNow();
     // ARIA child boxes use the frame viewport. ElementHandle returns coordinates in the main viewport.
     const box=selected.path.length?await element.boundingBox({timeout:caps.timeout}):node.box;
     if(!plain(box)||!["x","y","width","height"].every(key=>Number.isFinite(box[key]))||box.width<=0||box.height<=0||
        !await stillCurrent())return staleNow();
     if(selected.clickable&&node.cursor!=="pointer")return staleNow();
     const data={...before,ref,role:node.role,...frameField(selected.path),...(selected.clickable?{clickable:true}:{}),...(!formFields.has(node.role)&&selected.name?{name:selected.name}:{}),
       box:{x:box.x,y:box.y,width:box.width,height:box.height},enabled:node.disabled!==true,
       ...(!selected.clickable&&!interactive.has(node.role)?{capture_only:true}:{})};
     const matchesLink=href=>selected.link!==null&&linkDigest(href)===selected.link;
     if(useElement)return await useElement({data,element,locator,frame,stillCurrent,matchesLink});
     if(formFields.has(node.role)){
       const detail=await element.evaluate(readControl,controlValueOptions).catch(()=>null);
       if(!await stillCurrent())return staleNow();
       if(detail?.value!=null)data.value=clean(detail.value);
     }
     return {status:"OK",data};
   }catch(error){
     if(!valid())return staleNow();
     throw error;
   }finally{await element?.dispose();}
 }
 async function resolvePoint({revision,x,y,to},scope,usePoint){
   const state=active;
   const valid=()=>active===state&&live(state,scope)&&state.revision===revision;
   const binding=state?.binding;
   const current=async()=>valid()&&!!binding?.viewport&&sameScope(binding,await readBinding())&&valid();
   if(!await current())return stalePoint();
   const source={x,y},points=to?[source,to]:[source];
   if(points.some(point=>!coversPoint({x:0,y:0,...binding.viewport},point)))return {status:"INVALID_INPUT"};
   const handles=[];
   async function inspect(point,expected=null,pin=false){
     if(!valid())return stalePoint();
     const isolation=await protectedView();
     if(isolation.denial)return isolation.denial;
     for(const {locator,count,path} of isolation.entries){
       if(!count)continue;
       try{
         if(!path.length&&(await locator.evaluateAll(credentialGeometry,count)).some(box=>coversPoint(box,point)))
           return {status:"FORBIDDEN"};
         // Native bounding boxes use top-frame CSS coordinates even for an
         // opaque child frame. Keep fractional bounds for the overlay check.
         for(let i=0;i<count;i++){
           if(coversPoint(await locator.nth(i).boundingBox({timeout:caps.timeout}),point))
             return {status:"FORBIDDEN"};
         }
       }catch{return isolationUnavailable();}
     }
     if(!await current())return stalePoint();
     let hit;
     try{
       hit=await page.evaluateHandle(pointHit,{...point,selector:credentialFields});
       const {credential,inFrame,enabled,same,found}=await hit.evaluate((value,previous)=>({
         credential:value.credential,inFrame:value.inFrame,enabled:value.enabled,
         same:!previous||value.node===previous.node&&value.control===previous.control&&value.inFrame===previous.inFrame,
         found:!!value.node
       }),expected);
       if(credential)return {status:"FORBIDDEN"};
       if(!await current()||!same)return stalePoint();
       if(!found)return {status:"CONTROL_NOT_READY"};
       if(universal&&inFrame){
         const node=await hit.getProperty("node");
         try{
           const element=node.asElement();
           const frame=await element?.contentFrame()??await element?.ownerFrame();
           if(!await current()||!frame||frame===main||state.pointFrames?.get(frame)!==frameVersion(page,frame)||
              !isolation.entries.some(entry=>entry.frame===frame&&proofCurrent(entry)))
             return stalePoint();
         }finally{await node.dispose();}
       }
       if(!pin)return {in_frame:inFrame,enabled};
       const nameData=await hit.evaluate(pointIdentity,credentialFields);
       const control=await hit.getProperty("control");
       let safeName;
       try{
         ({safeName}=await control.evaluate(readProjection,{selector:credentialFields,mixed:!!isolation.count}));
       }finally{await control.dispose();}
       const role=roles.has(nameData.role)||nameData.role==="generic"?nameData.role:undefined;
       const name=safeName?clean(nameData.name):"";
       const target=hit;
       handles.push(target);
       hit=null;
       return {target,in_frame:inFrame,enabled,
         ...(role?{role}:{}),...(name?{name}:{})};
     }catch{return stalePoint();}
     finally{await hit?.dispose().catch(()=>{});}
   }
   try{
     const hits=[];
     for(const point of points){
       const hit=await inspect(point,null,true);
       if(hit.status)return hit;
       hits.push(hit);
     }
     return await usePoint({hits,inspect,stalePoint});
   }finally{await Promise.allSettled(handles.map(handle=>handle.dispose()));}
 }
 return Object.freeze({observe,snapshot,locate,resolve,resolvePoint,invalidate});
}
