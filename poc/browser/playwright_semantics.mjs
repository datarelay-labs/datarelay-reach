import {createHash,randomUUID} from "node:crypto";
import {readTextDocument} from "./text_document.mjs";
import {chooseTable,extractContent,extractOverview,extractRows,rowLimits} from "./page_extract.mjs";
import {otherPages,scrolledExtent,standingExtent} from "./table_extent.mjs";
import {callEnded,callTimeLeft} from "./call_signal.mjs";
import {controlHint,rowWords} from "./control_hint.mjs";
import {scrollInPage,stepPort,scrollState,putBack,goToEnd} from "./page_scroll.mjs";
import {givenRows} from "./given_rows.mjs";
import {isSecretField,masked,protectedWords,repeats,secretsInNames,secretTextSelector,withHelpers} from "./page_secrets.mjs";
import {baselineMainDocument,credentialFields,frameVersion,isolationUnavailable,loadedMainDocument,protectedBrowserView,restatedMainDocument,forwardDiagnostic} from "./playwright_protected_view.mjs";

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
// What stands below a field in the accessibility tree is its own text and the options of a native select, told as its value. A
// field may also own a list, a tree or a panel (`aria-owns`) that stands anywhere in the page: those are controls of their own.
const ownedPopups=new Set(["listbox","tree","grid","treegrid","menu","dialog"]);
const below=node=>formFields.has(node.role)&&Array.isArray(node.children)?
 node.children.filter(child=>child!==null&&typeof child==="object"&&ownedPopups.has(child.role)):node.children;
const flags=["disabled","checked","expanded","selected","pressed","invalid"];
const internalRef=/^(?:f[0-9]+)?e[0-9]+$/u;
export const observationLimits=Object.freeze({nodes:160,visited:480,text:180,bytes:16384,depth:12,ttlMs:300000,timeout:2000});
export const defaultDenseNodeThreshold=6000;
// What `render` (added to an observation by the navigation layer) can hold at its largest: every loading signal at once. A
// page of controls reserves this much of its byte budget so that the answer with `render` still fits in `observationLimits.bytes`.
export const renderBasis=Object.freeze(["document","requests","navigation","busy_region","progress_indicator","frames"]);
export const renderSignals=Object.freeze(["document_loading","requests_in_flight","busy_region","navigation_pending","progress_indicator","frame_loading"]);
const renderReserve=Object.freeze({state:"LOADING",signals:renderSignals,basis:renderBasis});
const caps=observationLimits;
const bytes=value=>Buffer.byteLength(JSON.stringify(value));
const plain=value=>value&&Object.getPrototypeOf(value)===Object.prototype;
const clean=value=>typeof value==="string"?Array.from(value.slice(0,caps.text*2).replace(/[\x00-\x1f\x7f-\x9f]/gu," ").trim())
 .slice(0,caps.text).join(""):"";
// A name longer than an item may carry is cut, and says so: it is no longer the name another tool would find the control by.
const cutName=value=>typeof value==="string"&&Array.from(value.replace(/[\x00-\x1f\x7f-\x9f]/gu," ").trim()).length>caps.text?{name_truncated:true}:{};
const digest=value=>createHash("sha256").update(value).digest("hex");
// What a control that is a link leads to, as far as it can be told again. One without any address (a button that calls itself a link, as the
// pagers of many tables do) is known by that; null is an address that cannot be held on to.
const linkDigest=(value="")=>typeof value==="string"&&value.length<=2048?digest(value):null;

const escapePattern=value=>value.replace(/[.*+?^${}()|[\]\\]/gu,"\\$&");
export const normalizeTargetName=(value,icons=[])=>{
 let name=value.replace(/\p{Co}/gu,"");
 for(const icon of icons){
   if(icon)name=name.replace(new RegExp("(?<![\\p{L}\\p{N}_])"+escapePattern(icon)+"(?![\\p{L}\\p{N}_])","gu"),"");
 }
 return name.replace(/\s+/gu," ").trim();
};
// A name as an observation shows it when it is cut stands for every name that begins so; the result is still only used when it is
// the only one.
const isCut=name=>Array.from(name).length>=caps.text;
const sameName=(actual,asked)=>{
 const left=normalizeTargetName(actual),right=normalizeTargetName(asked);
 return left===right||isCut(asked)&&left.startsWith(right);
};
const namePattern=name=>{
 const glyph="\\p{Co}*";
 const word=value=>Array.from(value).map(escapePattern).join(glyph);
 return new RegExp("^(?:\\s|\\p{Co})*"+
   normalizeTargetName(name).split(" ").map(word).join("(?:\\s|\\p{Co})+")+
   (isCut(name)?"":"(?:\\s|\\p{Co})*$"),"u");
};
// Icon fonts expose ligature source text when the markup does not hide it from ARIA.
function iconLigatures(root){
 if(root.hasAttribute("aria-label")||root.hasAttribute("aria-labelledby"))return [];
 const result=[];
 for(const node of root.querySelectorAll("span,i,[role=img]")){
   if(node.childElementCount||node.closest('[aria-hidden="true"],[hidden],[data-secret]'))continue;
   const token=node.textContent.trim();
   if(!/^[a-z][a-z0-9_ ]{0,63}$/iu.test(token))continue;
   const font=getComputedStyle(node).fontFamily;
   if(/(?:^|[ _-])(?:icons?|symbols)(?:[ _-]|["',]|$)/iu.test(font))result.push(token);
   if(result.length>=16)break;
 }
 return result;
}
const namedRole=(base,role,name)=>base.getByRole(role,{name:namePattern(name)});

function readControlInPage(element,{selector,limit,candidate,options=false}){
 if(element.closest(selector))return null;
 const rendered=element.tagName==="SELECT"?
   Array.from(element.selectedOptions).slice(0,limit).map(option=>option.label.slice(0,limit)).join(", "):
   typeof element.value==="string"?element.value:
   element.getAttribute("aria-valuetext")??element.getAttribute("aria-valuenow")??element.innerText;
 // A value a person keeps to themselves stays in the page; the answer says that it was withheld.
 const secret=isSecretField(element);
 const value=!secret&&typeof rendered==="string"?rendered.slice(0,limit):null;
 const isSelect=element.tagName==="SELECT";
 const combobox=isSelect||element.getAttribute("role")==="combobox";
 const optionData={};
 if(options&&combobox){
   if(isSelect){
     optionData.options=Array.from(element.options).slice(0,50).map(option=>({
       value:option.value.slice(0,limit),label:option.label.slice(0,limit),
       selected:option.selected,disabled:option.matches(":disabled")
     }));
     if(element.options.length>50)optionData.options_truncated=true;
   }else{
     const root=element.getRootNode();
     const ids=["aria-controls","aria-owns"].flatMap(attribute=>
       (element.getAttribute(attribute)??"").trim().split(/\s+/u).filter(Boolean));
     const owned=new Set([element,...ids.slice(0,8).map(id=>root.getElementById?.(id)).filter(Boolean)]);
     const nodes=new Set();
     const exclude=selector+',input,textarea,select,[contenteditable],[data-secret]';
     for(const owner of owned){
       if(owner.closest(exclude))continue;
       for(const option of owner.querySelectorAll('[role="option"]')){
         if(option.closest(exclude)||option.querySelector(exclude))continue;
         nodes.add(option);
         if(nodes.size>50)break;
       }
       if(nodes.size>50)break;
     }
     optionData.options=[...nodes].slice(0,50).map(option=>{
       const label=(option.getAttribute("aria-label")??option.textContent).replace(/\s+/gu," ").trim().slice(0,limit);
       return {value:(option.getAttribute("value")??option.getAttribute("data-value")??label).slice(0,limit),label,
         selected:option.getAttribute("aria-selected")==="true",disabled:!!option.closest('[aria-disabled="true"]')};
     });
     if(nodes.size>50)optionData.options_truncated=true;
   }
 }
 function labelsForControl(){
   const normalize=text=>text?.replace(/\s+/gu," ").trim()??"";

   const excluded=selector+', input, textarea, select, [contenteditable], [role="textbox"], [data-secret], [hidden], [aria-hidden="true"]';
   const plainLabel=label=>{
     if(!label||label.closest(excluded))return "";
     const walker=document.createTreeWalker(label,NodeFilter.SHOW_TEXT);
     let text="",node;
     while((node=walker.nextNode())&&text.length<=512){
       if(!node.parentElement?.closest(excluded))text+=" "+node.nodeValue;
     }
     return normalize(text);
   };
   // A form often puts the word for a field in front of what it is wrapped in, bound by nothing: "Time Type", "From:". The nearest
   // short text before it counts, as long as no other control is between the two.
   const beside=()=>{
     const controls=selector+',input,textarea,select,button,a[href],[contenteditable],[role="textbox"],[role="combobox"],[role="button"],[role="slider"]';
     for(let node=element,level=0;node?.parentElement&&level<6;node=node.parentElement,level++){
       for(let before=node.previousSibling;before;before=before.previousSibling){
         if(before.nodeType===Node.TEXT_NODE){
           const text=normalize(before.nodeValue);
           if(text)return text.length<=60?text:"";
           continue;
         }
         if(before.nodeType!==Node.ELEMENT_NODE)continue;
         if(before.matches(controls)||before.querySelector(controls))return "";
         if(!before.checkVisibility({visibilityProperty:true}))continue;
         const text=plainLabel(before);
         if(text)return text.length<=60?text:"";
       }
     }
     return "";
   };
   const labels=[element.getAttribute("aria-label"),element.getAttribute("placeholder"),
     ...Array.from(element.labels??[],plainLabel)];
   const labelledBy=element.getAttribute("aria-labelledby")?.trim().split(/\s+/u)??[];
   if(labelledBy.length){
     const external=labelledBy.map(id=>plainLabel(element.getRootNode().getElementById?.(id)));
     if(external.every(Boolean))labels.push(external.join(" "));
   }
   const explicit=labels.map(normalize).filter(Boolean);
   const preceding=element.previousElementSibling;
   const sibling=preceding&&!preceding.matches("button,a,[role=button],[role=link]")&&
     preceding.checkVisibility({visibilityProperty:true})?plainLabel(preceding):"";
   const adjacentNode=element.previousSibling;
   const adjacent=adjacentNode&&adjacentNode.nodeType===Node.TEXT_NODE?normalize(adjacentNode.nodeValue):"";
   return {explicit,fallback:(explicit[0]||adjacent||sibling||beside()).slice(0,120)};
 }
 const {explicit,fallback}=labelsForControl();
 const expected=candidate?.replace(/\s+/gu," ").trim();
 const current=typeof element.value==="string"?element.value.trim():element.isContentEditable?element.innerText.trim():"";
 return {name:!!expected&&(!current||!expected.includes(current))&&explicit.includes(expected),
   // A combobox that shows its choice in its tooltip as well has that choice for a name. It says what is chosen, not what it is.
   ...(combobox&&expected&&expected===current.replace(/\s+/gu," ")&&!explicit.length?{named_by_value:true}:{}),
   value,...(secret&&rendered?{secret:true}:{}),
   ...(combobox?{fallback:fallback||(isSelect?"Unlabelled select":"Unlabelled combobox")}:fallback?{hint:fallback}:{}),...optionData};
}
const readControl=withHelpers(readControlInPage,isSecretField);
const readSecretsInNames=withHelpers(secretsInNames,isSecretField);
const holdsSecret=withHelpers((element,selector)=>[element,...element.querySelectorAll(selector+",input,textarea")]
 .some(node=>node.matches("[data-secret]")||isSecretField(node)),isSecretField);
function addControlDetails(data,detail,selected){
 if(detail?.value!=null)data.value=clean(detail.value);
 if(detail?.secret)data.value_withheld=true;
 if(detail?.options)data.options=detail.options;
 if(detail?.options_truncated)data.options_truncated=true;
 if(selected.fallback||!selected.name&&detail?.fallback)data.label_hint=selected.fallback||detail.fallback;
}
const textRoles=new Set(["cell","row","rowheader","columnheader","table","region","main","navigation","listitem","heading","status","alert","dialog","alertdialog"]);
const fieldValue=field=>field?.value!=null?{value:clean(field.value)}:field?.secret?{value_withheld:true}:{};
const controlValueOptions={selector:credentialFields,limit:caps.text*2};
// How a table goes on that is not all there.
const ONWARD={pager:"this is one page of a pager: press the control in paging.next, wait, and read rows again",
 more:"these are not all rows: press the control in paging.next, wait, and read rows again",
 unclear:"these may not be all rows: look at the page for what leads to others",
 last:"this is the last page of a pager: the other rows are on the pages before it",
 unseen:"this is one page of several, and the control that leads on was not found: look for it at the end of the table, press it, wait, and read rows again"};
const wayOn=paging=>ONWARD[paging.kind==="pager"&&(paging.last_page||paging.total!==undefined&&paging.shown?.[1]===paging.total)?"last":paging.kind==="unclear"||paging.next?.ref?paging.kind:"unseen"];
const boxKeys=["x","y","width","height"];
const geometry=box=>plain(box)&&boxKeys.every(key=>Number.isFinite(box[key]))&&box.width>0&&box.height>0?
 {x:box.x,y:box.y,width:box.width,height:box.height}:null;
// Whether a box lies in another one, by its middle: words on a line reach a little out of it.
const within=(inner,outer)=>{
 const x=inner?.x+inner?.width/2,y=inner?.y+inner?.height/2;
 return !!outer&&x>=outer.x&&y>=outer.y&&x<=outer.x+outer.width&&y<=outer.y+outer.height;
};
const sameBox=(left,right)=>left&&right&&boxKeys.every(key=>left[key]===right[key]);
const frameField=path=>path.length?{frame:path}:{};

function readProjectionInPage(element,{selector,hint,generic,mixed,limit,depth}){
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
 const said=hint&&!generic?controlHint(element,selector+",[data-secret]"):null,label=said?.text??"";
 if(!generic)return {label,...(said?{label_source:said.source}:{}),...(hint?{words:rowWords(element)}:{}),safeName};
 // A clickable picture without a word in it has what stands for one.
 const picture=text=>{const found=hint&&!text.replace(/\p{Co}/gu,"").trim()?controlHint(element,selector+",[data-secret]"):null;return found?{label:found.text,label_source:found.source}:{};};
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
 return {text:text.replace(/\s+/gu," ").trim(),truncated,safeName,...picture(text)};
}
const readProjection=Object.defineProperty(withHelpers(readProjectionInPage,controlHint,rowWords,protectedWords,masked,repeats,isSecretField),"name",{value:"readProjection"});
const hintsOf=withHelpers((elements,skip)=>elements.slice(0,2000).map(element=>controlHint(element,skip)?.text??null),controlHint,protectedWords,masked,repeats,isSecretField);
const hintOf=withHelpers((element,skip)=>controlHint(element,skip),controlHint,protectedWords,masked,repeats,isSecretField);
const rowsWords=withHelpers(rows=>rows.slice(0,5000).map(row=>rowWords(row)),rowWords);
const wordsOf=withHelpers(element=>rowWords(element),rowWords);

function credentialGeometry(elements,limit){
 // Remembered for as long as the document lives, so that a password its page shows as text later is still one (isSecretField).
 const seen=globalThis[Symbol.for("reach.secret-fields")]??=new WeakSet();
 for(const element of elements)seen.add(element);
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

export const staleReference=(reason="element_changed")=>({status:"STALE_REFERENCE",data:{reason}});
const stale=()=>staleReference("observation_changed");
const stalePoint=(reason="point_target_changed")=>({status:"STALE_REFERENCE",data:{reason,hint:"Reobserve the page in compact or interactive mode and use coordinates from that viewport."}});
const pointBinding=()=>({
 viewport:{width:innerWidth,height:innerHeight},dpr:devicePixelRatio,
 scroll:{x:scrollX,y:scrollY},documentId:performance.timeOrigin
});
const coversPoint=(box,{x,y})=>box&&box.width>0&&box.height>0&&
 x>=box.x&&y>=box.y&&x<box.x+box.width&&y<box.y+box.height;

// What can be operated and where it lies, at the moment a page was looked at. A point says a place; what the caller means is
// what was there then.
function controlsInView(limit){
 const found=[],roots=[document];
 const describe=element=>[element.localName,element.getAttribute("role"),element.getAttribute("aria-label")??element.textContent.slice(0,200).replace(/\s+/gu," ").trim()].join("|");
 for(let i=0;i<roots.length;i++)for(const node of roots[i].querySelectorAll("*")){
   if(node.shadowRoot)roots.push(node.shadowRoot);
   if(!node.matches("button,a[href],area[href],input,textarea,select,[role]"))continue;
   const {x,y,width,height}=node.getBoundingClientRect();
   if(!width||!height||x>=innerWidth||y>=innerHeight||x+width<=0||y+height<=0)continue;
   if(found.length>=limit)return {found,complete:false,describe};
   found.push({node,box:{x,y,width,height},is:describe(node)});
 }
 return {found,complete:true,describe};
}
// Whether the control under a point is one that lay there when the page was looked at: the same element, or, where the page drew it
// anew, one of the same kind and name in the same place.
function wasThere(hit,{view,x,y}){
 const {control,inFrame}=hit;
 if(inFrame||!view||!control?.matches("button,a[href],area[href],input,textarea,select,[role]"))return true;
 const covers=({box})=>x>=box.x-2&&y>=box.y-2&&x<box.x+box.width+2&&y<box.y+box.height+2;
 const is=view.describe(control),box=control.getBoundingClientRect();
 const near=entry=>["x","y","width","height"].every(key=>Math.abs(entry.box[key]-box[key])<=2);
 return !view.complete||view.found.some(entry=>covers(entry)&&(entry.node===control||entry.is===is&&near(entry)));
}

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

// What such an answer never lists: an element whose own role is one of these is no control, whatever else it carries. A grid has
// hundreds of them on the screen, and looked up one by one they used up the time and the number of targets of an answer.
const structuralRoles=[...roles].filter(role=>!interactive.has(role)&&role!=="text");

// Playwright serializes this function into the document. Only model cases where both
// the accessible name and the snapshot's text/role shape can be determined locally.
async function denseViewportInPage(root,args){
 // Page.evaluateHandle supplies just the argument object. A locator can also
 // supply its document root as the first argument.
 const {selector,structural=[],credentials,scanLimit,targetLimit,budgetMs,totalMs,prior,mixed,valueLimit,detailLimit,detailDepth}=args??root;
 const documentRoot=args?root:document.documentElement;
 const started=performance.now();
 const walker=document.createTreeWalker(document.body??documentRoot,NodeFilter.SHOW_ELEMENT);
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
 const candidates=[],disclosed=[],omitted={shadow:0,large:0};
 const expandedPanels=new Set([...document.querySelectorAll('[aria-expanded="true"][aria-controls]')]
   .flatMap(node=>node.getAttribute("aria-controls").trim().split(/\s+/u)));
 // The scan holds the page's thread for one slice at a time. A page that needs more than one is scanned further after the
 // page had its turn, and a scan that ends before the document does says so: what it did not reach is not "out of view".
 let sliceEnd=started+budgetMs,ended=null;
 for(let i=0;disclosed.length<targetLimit;i++){
   if(i>=scanLimit){ended="limit";break;}
   if(performance.now()>=sliceEnd){
     if(performance.now()>=started+totalMs){ended="time";break;}
     await new Promise(resolve=>setTimeout(resolve,0));
     sliceEnd=performance.now()+budgetMs;
   }
   const node=walker.nextNode();
   if(!node)break;
   if(!node.matches(selector)&&!pointerTarget(node))continue;
   if(structural.includes(node.getAttribute("role")?.trim().split(/\s+/u)[0].toLowerCase()))continue;
   if(node.closest(credentials))continue;
   const box=node.getBoundingClientRect();
   const expanded=node.closest("details[open], [aria-expanded=true]");
   // Expanded controlled panels may be siblings of their disclosure button.
   let revealed=expanded&&expanded!==node;
   if(!revealed&&expandedPanels.size){
     for(let ancestor=node.parentElement;ancestor&&!revealed;ancestor=ancestor.parentElement)
       revealed=expandedPanels.has(ancestor.id);
   }
   if(box.width<=0||box.height<=0||!revealed&&(box.left>=innerWidth||box.top>=innerHeight||box.right<=0||box.bottom<=0))continue;
   if(!revealed&&candidates.length>=targetLimit)continue;
   if(!node.checkVisibility({visibilityProperty:true}))continue;
   // The locator snapshot walks its whole subtree before applying depth.
   const descendants=document.createTreeWalker(node,NodeFilter.SHOW_ALL);
   let size=0,shadow=Boolean(node.shadowRoot);
   for(let child;!shadow&&size<128&&(child=descendants.nextNode());size++)
     shadow=Boolean(child.shadowRoot);
   if(shadow||size===128){omitted[shadow?"shadow":"large"]++;continue;}
   let ancestor=node,nesting=0;
   for(;ancestor?.parentElement&&nesting<48;ancestor=ancestor.parentElement)nesting++;
   if(ancestor===documentRoot)(revealed?disclosed:candidates).push({node,revealed});
 }
 // Where a target is and how it is addressed are read together, after the last turn the page had.
 const placed=[...disclosed,...candidates].flatMap(({node,revealed})=>{
   if(!node.isConnected)return [];
   const box=node.getBoundingClientRect();
   if(box.width<=0||box.height<=0||!revealed&&(box.left>=innerWidth||box.top>=innerHeight||box.right<=0||box.bottom<=0))return [];
   const path=[];
   for(let ancestor=node;ancestor.parentElement;ancestor=ancestor.parentElement)path.push(index(ancestor));
   path.reverse();
   // The same place twice: as a selector the element can be checked against, and as a path the browser itself walks down. Playwright
   // looks a CSS path up from its end, among every element that is a child of the same number, which took five times as long in a grid.
   return [{node,box,selector:":root > "+path.map(at=>":nth-child("+at+")").join(" > "),
     place:"xpath=/*"+path.map(at=>"/*["+at+"]").join("")}];
 });
 const normalize=text=>text.replace(/[\u200b\u00ad]/gu,"").trim().replace(/\s+/gu," ");
 const referenceAttributes=["aria-labelledby","aria-describedby","aria-owns"];
 const hasReferences=node=>referenceAttributes.some(attribute=>node.hasAttribute(attribute));
 const credentialDependency=root=>{
   const seen=new Set();
   const pending=[root];
   while(pending.length){
     const element=pending.pop();
     if(seen.has(element))continue;
     seen.add(element);
     // Bound traversal of externally referenced subtrees as well as the candidate.
     if(seen.size>512||element.closest(credentials)||element.shadowRoot||element.matches("slot, iframe, frame"))return true;
     if(element.childElementCount>512)return true;
     for(const child of element.children)pending.push(child);
     for(const label of element.labels??[])pending.push(label);
     for(const attribute of referenceAttributes){
       for(const id of (element.getAttribute(attribute)??"").split(/\s+/u)){
         const dependency=id&&element.getRootNode().getElementById(id);
         if(dependency)pending.push(dependency);
       }
     }
   }
   return false;
 };
 function plainText(element,omitted=null){
   const style=getComputedStyle(element);
   if(element.shadowRoot||element.assignedSlot||
      element.matches(credentials+', [hidden], [inert], [aria-hidden], [contenteditable], [data-secret]')||
      hasReferences(element)||style.content!=="normal"||style.display.includes("list-item")||
      !element.checkVisibility({visibilityProperty:true,opacityProperty:true,contentVisibilityAuto:true}))return null;
   for(const pseudo of ["::before","::after"]){
     if(!["none","normal"].includes(getComputedStyle(element,pseudo).content))return null;
   }
   let text="";
   for(const child of element.childNodes){
     if(child===omitted){
       if(getComputedStyle(child).display!=="inline")text+=" ";
     }else if(child.nodeType===Node.TEXT_NODE){
       text+=child.nodeValue;
     }else if(child.nodeType===Node.ELEMENT_NODE){
       // Single-text inline spans are flattened by the AI snapshot. Other
       // descendants can contribute separate AX nodes or change whitespace.
       if(!child.matches("span")||child.matches("[role],[aria-label],[title],[tabindex]")||
          child.childNodes.length!==1||child.firstChild.nodeType!==Node.TEXT_NODE||
          getComputedStyle(child).display!=="inline")return null;
       const part=plainText(child);
       if(part===null)return null;
       text+=part;
     }
   }
   return text;
 }
 // A pointer-cursor div or span without a role is a clickable generic: the AX snapshot reports it as `generic` with no name, its
 // text is read from the DOM text nodes outside form controls (readProjection), its identity is fastElementIdentity's. Anything
 // with a role or a name source the page does not model (aria-label, title) goes through the AX path.
 function genericTarget(element,rect,tag){
   if(!["div","span"].includes(tag)||element.hasAttribute("aria-label")||element.hasAttribute("title"))return {fallback:"role"};
   const box={x:Math.round(rect.x),y:Math.round(rect.y),width:Math.round(rect.width),height:Math.round(rect.height)};
   if(!box.width||!box.height||getComputedStyle(element).pointerEvents==="none")return {fallback:"unreferenced_geometry"};
   for(let node=element;node;node=node.parentElement){
     if(node.shadowRoot||node.assignedSlot||node.matches(credentials+', [hidden], [inert], [aria-hidden], [contenteditable]'))
       return {fallback:"ancestry"};
   }
   // The AX snapshot drops a generic wrapper that only holds one element (its child becomes the node), so a wrapper without
   // text of its own is left to the AX path.
   if(element.childElementCount&&![...element.childNodes].some(child=>child.nodeType===Node.TEXT_NODE&&child.nodeValue.trim()))
     return {fallback:"wrapper"};
   const skip=credentials+", input, textarea, select, [contenteditable], [role=textbox], [hidden], [aria-hidden=true], script, style";
   const walker=document.createTreeWalker(element,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT,{
     acceptNode:node=>node.nodeType===Node.ELEMENT_NODE&&node.matches(skip)?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_ACCEPT
   });
   let text="",truncated=false,visited=0;
   for(let node=walker.nextNode();node;node=walker.nextNode()){
     if(++visited>detailLimit){truncated=true;break;}
     let nesting=0;
     for(let parent=node.parentNode;parent!==element;parent=parent.parentNode){
       if(++nesting>=detailDepth){truncated=true;break;}
     }
     if(node.nodeType===Node.TEXT_NODE&&text.length<detailLimit)text+=" "+node.nodeValue.slice(0,detailLimit-text.length);
   }
   const identity={tag,attributes:["role","aria-label","aria-labelledby","title","tabindex","contenteditable","type","href"]
     .map(name=>name==="href"?element.hasAttribute(name):element.getAttribute(name)),
     landmarkContext:element.closest("article, aside, main, nav, section, [role=article], [role=complementary], [role=main], [role=navigation], [role=region]")!==null,
     cursor:getComputedStyle(element).cursor};
   return {node:{role:"generic",cursor:"pointer",box},field:null,identity,
     detail:{text:text.replace(/\s+/gu," ").trim(),truncated,safeName:true}};
 }
 function project(element,rect){
   if(hasReferences(element))return {fallback:"aria_reference"};
   const tag=element.localName;
   if(!element.matches(selector))return genericTarget(element,rect,tag);
   const explicit=element.getAttribute("role");
   const nativeRoles={button:"button",textarea:"textbox",select:element.multiple||element.size>1?"listbox":"combobox"};
   const inputRoles={text:"textbox",email:"textbox",tel:"textbox",url:"textbox",search:"searchbox",
     number:"spinbutton",range:"slider",checkbox:"checkbox",radio:"radio"};
   const role=explicit??(tag==="a"?element.hasAttribute("href")&&"link":
     tag==="input"?(!element.hasAttribute("list")&&inputRoles[element.type]):nativeRoles[tag]??(tag==="img"&&"img"));
   const supportedExplicit=role==="img"&&tag==="img"||
     ["button","link","tab","menuitem"].includes(role)&&["a","button","div","span"].includes(tag);
   if(!role||explicit&&!supportedExplicit)return {fallback:"role"};
   const box={x:Math.round(rect.x),y:Math.round(rect.y),width:Math.round(rect.width),height:Math.round(rect.height)};
   if(!box.width||!box.height||getComputedStyle(element).pointerEvents==="none")
     return {fallback:"unreferenced_geometry"};
   let ariaDisabled;
   for(let node=element;node;node=node.parentElement){
     if(node.shadowRoot||node.assignedSlot||node.matches(credentials+', [hidden], [inert], [aria-hidden], [contenteditable]'))
       return {fallback:"ancestry"};
     const disabled=node.getAttribute("aria-disabled")?.toLowerCase();
     if(ariaDisabled===undefined&&(disabled==="true"||disabled==="false"))ariaDisabled=disabled==="true";
   }
   const form=["textbox","searchbox","combobox","spinbutton","slider"].includes(role);
   const nativeField=["input","textarea","select"].includes(tag);
   const ariaLabel=element.getAttribute("aria-label")??"";
   const explicitName=normalize(ariaLabel);
   let rawName=explicitName,content="",labels=[];
   if(nativeField){
     if(!explicitName){
       labels=Array.from(element.labels??[],label=>{
         const text=plainText(label,element);
         return text===null?null:{text,hint:Array.from(label.childNodes,child=>
           child===element||child.nodeType===Node.COMMENT_NODE?"":child.textContent).join(" ")};
       });
       if(labels.some(label=>label===null))return {fallback:"complex_label"};
       rawName=normalize(labels.map(label=>label.text).join(" "));
     }
     // For non-form input roles the old projection can expose snapshot text.
     // Those supported here are checkbox and radio, whose value is omitted by AX.
     if(tag==="select"&&(role==="listbox"||!Array.from(element.children).every(option=>
       option.matches("option:not([role])")&&!option.childElementCount)))return {fallback:"select_structure"};
   }else if(role==="img"){
     rawName ||= normalize(element.getAttribute("alt")??"");
   }else{
     if(!explicitName&&(element.labels?.length||element.hasAttribute("title")&&tag==="button"))
       return {fallback:"native_name"};
     const text=plainText(element);
     if(text===null)return {fallback:"complex_content"};
     content=normalize(text);
     rawName ||= content;
   }
   if(!rawName||rawName.length>512)return {fallback:"missing_or_long_name"};
   if((role==="checkbox"||role==="radio")&&plainText(element)!=="")
     return {fallback:"complex_content"};
   const node={role,name:rawName,box};
   if(content&&content!==rawName)node.text=content;
   if(role!=="img"&&(ariaDisabled||element.matches(":disabled")))node.disabled=true;
   if(element.closest("fieldset[disabled]")&&!node.disabled)return {fallback:"disabled_fieldset"};
   if(["button","checkbox","combobox","link","menuitem","tab"].includes(role)&&
      element.getAttribute("aria-expanded")==="true")node.expanded=true;
   if(role==="button"){
     const pressed=element.getAttribute("aria-pressed");
     if(pressed==="true"||pressed==="mixed")node.pressed=pressed==="true"?true:pressed;
   }
   if(role==="tab"&&element.getAttribute("aria-selected")?.toLowerCase()==="true")node.selected=true;
   if(["checkbox","radio"].includes(role)&&(element.checked||element.indeterminate))
     node.checked=element.indeterminate?"mixed":true;
   if(form||role==="checkbox"){
     const invalid=element.getAttribute("aria-invalid");
     if(invalid?.trim()&&invalid.toLowerCase()!=="false"&&!["grammar","spelling"].includes(invalid))node.invalid=true;
   }
   // Only the candidate's ordinary form value is read, after checking the
   // credential boundary. Labels and other descendants are text-only reads.
   let field=null;
   if(form){
     const ordinaryValue=element.value;
     const value=tag==="select"?Array.from(element.selectedOptions).slice(0,valueLimit)
       .map(option=>option.label.slice(0,valueLimit)).join(", "):ordinaryValue;
     const current=ordinaryValue.trim();
     const explicitLabels=[ariaLabel,element.getAttribute("placeholder"),...labels.map(label=>label.hint)]
       .map(text=>text?.replace(/\s+/gu," ").trim()).filter(Boolean);
     const expected=rawName.replace(/\s+/gu," ").trim();
     // readControl checks each individual label and its exact spacing.
     if(!explicitName&&labels.length!==1||explicitName&&ariaLabel.replace(/\s+/gu," ").trim()!==expected)
       return {fallback:"label_normalization"};
     const secret=isSecretField(element);
     field={name:(!current||!expected.includes(current))&&explicitLabels.includes(expected),
       value:secret?null:value.slice(0,valueLimit),...(secret&&ordinaryValue?{secret:true}:{})};
   }
   const identity={tag,...(role==="link"?{href:element.href,documentId:performance.timeOrigin}:{})};
   if(role==="link")node.url=element.getAttribute("href");
   return {node,field,identity,detail:{safeName:true}};
 }
 const previous=new Map(prior.map(({element,key})=>[element,key]));
 const rows=[],elements=[];
 const guardDependencies=mixed||document.querySelector(credentials)!==null;
 for(const {node,box,selector,place} of placed.slice(0,targetLimit)){
   // The AX path decides what a control that depends on a credential subtree may show; the page read never does.
   const projected=guardDependencies&&credentialDependency(node)?{fallback:"credential_dependency"}:project(node,box);
   rows.push({selector,place,needs_ax:!projected.node,prior:previous.get(node),...projected});
   elements.push(node);
 }
 return [rows,...elements,{ended,omitted}];
}
const denseViewportProjection=withHelpers(denseViewportInPage,isSecretField);
async function readDenseViewport(page,args,timeout){
 let timer,expired=false;
 const read=async()=>{
   const array=await page.evaluateHandle(denseViewportProjection,args);
   let properties,transferred=false;
   try{
     properties=await array.getProperties();
     const rows=await properties.get("0").jsonValue();
     if(expired)return null;
     const {ended,omitted}=await properties.get(String(rows.length+1)).jsonValue();
     if(expired)return null;
     const viewport=rows.map((row,index)=>({...row,handle:properties.get(String(index+1)).asElement()}));
     transferred=true;
     return {rows:viewport,ended,omitted};
   }finally{
     void Promise.allSettled([
       array.dispose(),
       ...Array.from(properties??[],([key,handle])=>!transferred||!handle.asElement()?handle.dispose():null)
     ]);
   }
 };
 try{
   return await Promise.race([read(),new Promise(resolve=>{
     timer=setTimeout(()=>{expired=true;resolve(null);},timeout);
   })]);
 }finally{clearTimeout(timer);}
}
// Chromium's generated image page need not have an HTML accessibility snapshot.
function enlargedImages(selector){
 const imageDocument=document.contentType.startsWith("image/");
 const visible=node=>!node.closest(selector+', [hidden], [inert], [aria-hidden="true"]')&&
   node.checkVisibility({visibilityProperty:true})&&node.getBoundingClientRect().width>0;
 const images=[];
 for(const image of document.images){
   const modal=image.closest('[role="dialog"][aria-modal="true"], [role="alertdialog"][aria-modal="true"], dialog:modal');
   if(!imageDocument&&!modal||!visible(image))continue;
   images.push({kind:imageDocument?"image_document":"modal",
     alt:image.getAttribute("alt"),title:image.getAttribute("title"),
     width:image.naturalWidth,height:image.naturalHeight});
   if(images.length===8)break;
 }
 return images;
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
   if(node.matches(selector)||node.getAttribute("aria-hidden")==="true"||node.hasAttribute("hidden")||link&&node.hasAttribute("inert"))return null;
 }
 if(!element.isConnected)return null;
 if(link&&element.getAttribute("role")&&!element.getAttribute("role").split(/\s+/u).includes("link"))return null;
 return {tag:element.localName,...(link?{href:element.href,documentId:performance.timeOrigin}:{}),
   ...(generic?{
     attributes:["role","aria-label","aria-labelledby","title","tabindex","contenteditable","type","href"]
       .map(name=>name==="href"?element.hasAttribute(name):element.getAttribute(name)),
     landmarkContext:element.closest("article, aside, main, nav, section, [role=article], [role=complementary], [role=main], [role=navigation], [role=region]")!==null,
     cursor:getComputedStyle(element).cursor
   }:{})};
}

// Everything an accessible name and role are computed from, for the element itself: while none of it changed, neither did they. It is
// one small read of the element, so a check that repeats just before the input can ask it instead of the role query of the page.
const nameSources=withHelpers(function readNameSources(element,identity){
 const own=fastElementIdentity(element,identity);
 if(!own)return null;
 const root=element.getRootNode(),text=node=>node?(node.innerText??node.textContent??"").slice(0,4000):null;
 const named=["aria-labelledby","aria-describedby"].flatMap(name=>(element.getAttribute(name)??"").split(/\s+/u).filter(Boolean))
   .slice(0,16).map(id=>text(root.getElementById?.(id)));
 return JSON.stringify([own,["role","aria-label","title","alt","placeholder","type","aria-roledescription"].map(name=>element.getAttribute(name)),
   /^(?:button|submit|reset)$/u.test(element.type??"")&&element.localName==="input"?element.value:null,
   ["input","select","textarea"].includes(element.localName)?null:text(element),
   [...element.labels??[]].slice(0,16).map(text),[...element.querySelectorAll?.("img[alt],svg title,[aria-label]")??[]].slice(0,32)
     .map(node=>node.getAttribute("alt")??node.getAttribute("aria-label")??node.textContent.slice(0,200)),named]);
},fastElementIdentity);

const sameMutation=(left,right)=>left&&right&&left.origin===right.origin&&left.count===right.count;
// What changed between two samples of the document's mutation counters: counts by kind and by attribute class (fixed
// vocabulary, no page text), so a continuation refused for a changed page can be diagnosed from evidence.
function mutationDelta(from,to){
 if(!from?.kinds||!to?.kinds)return null;
 const diff=(a,b)=>Object.fromEntries(Object.entries(b??{}).map(([key,value])=>[key,value-(a?.[key]??0)]).filter(([,value])=>value>0));
 return {kinds:diff(from.kinds,to.kinds),attributes:diff(from.attributes,to.attributes)};
}

const detailArgs=(unnamed,generic,mixed)=>({selector:credentialFields,hint:unnamed,generic,mixed,limit:caps.visited,depth:caps.depth});
const fieldArgs=candidate=>({...controlValueOptions,candidate});
const identityArgs=(generic,link=false)=>({selector:credentialFields,generic,link});
// A button or a field needs no reading for this: its reference finds the very element the snapshot saw or nothing, so its tag cannot
// have changed, and whether it may be used is asked when it is. A table of a few hundred buttons cost a request each otherwise, and
// those were most of what an observation took once several browsers were busy.
const laterIdentity=Object.freeze({tag:null});
/** A name made of the private signs of an icon font is a drawing and no name. */
const glyphs=name=>!name.replace(/\p{Co}/gu,"").trim();
const readGeneric=withHelpers(function readGenericInPage(element,{detail,identity}){
 return {detail:readProjectionInPage(element,detail),identity:fastElementIdentity(element,identity)};
},controlHint,rowWords,readProjectionInPage,fastElementIdentity,protectedWords,masked,repeats,isSecretField);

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
   if(slot.state!=="running")return undefined;
   slot.taken=true;
   return slot.promise;
  },
  // What was read ahead and never asked for is given back (an element handle holds its element in the page).
  stop(){
   stopped=true;
   for(const {job,state,promise,taken} of queue)
    if(state==="running"&&!taken&&job.drop)void promise.then(job.drop);
  }
 };
}

const candidateLimit=8;

export function createSemanticObserver(page,fileTransfer=false,
 {snapshotBudgetMs=8000,compactBudgetMs=4000,denseNodeThreshold=defaultDenseNodeThreshold,resolveMode="auto",loginDominanceK=3,readConcurrency=12,mainStatus,textResponse,readRender}={}){
 if(!Number.isInteger(readConcurrency)||readConcurrency<1||readConcurrency>32)
   throw Error("Invalid readConcurrency");
 if(!Number.isInteger(snapshotBudgetMs)||snapshotBudgetMs<1000||snapshotBudgetMs>30000)
   throw Error("Invalid snapshotBudgetMs");
 if(!Number.isInteger(compactBudgetMs)||compactBudgetMs<1000||compactBudgetMs>30000)
   throw Error("Invalid compactBudgetMs");
 if(!Number.isInteger(denseNodeThreshold)||denseNodeThreshold<500||denseNodeThreshold>200000)
   throw Error("Invalid denseNodeThreshold");
 if(!["auto","fast","snapshot"].includes(resolveMode))throw Error("Invalid resolveMode");
 const configuredMode=resolveMode;
 let active=null,epoch=0,documentToken=null,contentPage=null,rowPage=null,textPage=null,lastCause=null;
 // A document whose whole-page accessibility snapshot did not finish in its budget is read through the viewport-scoped DOM read
 // for a while, so a slow page is not asked for the same expensive snapshot on every call.
 let slowSnapshot=null;
 const slowSnapshotMemoryMs=60000;
 function release(state){
   for(const {handle,pinned,downloadPin} of (state?.pendingRefs??state?.refs)?.values()??[])
     if(handle??pinned??downloadPin)void (handle??pinned??downloadPin).dispose().catch(()=>{});
   void state?.controls?.dispose().catch(()=>{});
 }
 const readControls=async()=>{try{return await page.evaluateHandle(controlsInView,4000);}catch{return null;}};
 function invalidate(){
   epoch++;
   release(active);
   lastCause="document_changed";
   active=documentToken=contentPage=rowPage=textPage=null;
 }
 // Framenavigated also fires for History API changes, including same-document
 // DP navigation. Replacing a node without navigation removes its ARIA ref.
 const main=page.mainFrame?.()??page;
 frameVersion(page,main);
 // A main-frame event that neither loaded a document nor changed the address (a History API call that
 // restates the current address, which single-page applications make routinely) leaves every control as it
 // was, so it does not invalidate. Other events invalidate normal references immediately. Keep the old projection
 // until the next observation so a download can prove its pinned main-frame anchor survived an address change.
 const frameChanged=frame=>{
   if(!frame||frame===main){
     if(restatedMainDocument(page,frame))return;
     if(loadedMainDocument(page,frame)){invalidate();return;}
     epoch++;
     lastCause="document_changed";
     documentToken=contentPage=rowPage=textPage=null;
   }
 };
 for(const event of ["framenavigated","frameattached","framedetached"])page.on?.(event,frameChanged);
 const protectedView=(overview=false)=>protectedBrowserView(page,{overview,loginDominanceK,mainStatus});
 const sameScope=(left,right)=>JSON.stringify(left)===JSON.stringify(right);
 const refKey=(ref,path)=>path.join(".")+"/"+ref;
 // A link with neither a name nor text says where it goes by its path alone (no query, fragment or other origin): enough to tell a
 // logo from a case link without showing an address that may carry an identifier or a token (MCP-09).
 // A control whose box lies wholly outside the visible viewport (a closed drawer parked off screen, content scrolled away) says so, so
 // that the caller does not take it for something on the screen (MCP-08).
 const outsideViewport=box=>{
   const view=page.viewportSize?.();
   if(!box||!view)return false;
   return box.x+box.width<=0||box.y+box.height<=0||box.x>=view.width||box.y>=view.height;
 };
 const pathHint=value=>{
   if(typeof value!=="string"||!value)return null;
   try{
     const base=new URL(page.url()),url=new URL(value,base);
     return url.origin===base.origin&&url.pathname.length>1?url.pathname.slice(0,120):null;
   }catch{return null;}
 };
 const refLocator=(ref,frame)=>(frame===page.mainFrame?.()?page:frame).locator("aria-ref="+ref);

 const inScope=(state,scope)=>state?.documentEpoch===epoch&&sameScope(scope(),state.observed);
 const live=(state,scope)=>inScope(state,scope)&&Date.now()<state.expires;
 const sameEntry=(left,right)=>left&&right&&left.frame===right.frame&&left.version===right.version&&
   left.count===right.count;
 const proofCurrent=entry=>frameVersion(page,entry.frame)===entry.version;
 const stableIsolation=(before,after,dependencies=[])=>{
   const earlier=new Map(before.entries.map(entry=>[entry.frame,entry]));
   const later=new Map(after.entries.map(entry=>[entry.frame,entry]));
   // The main document must keep its proof when it holds credential fields. A child frame that changed, appeared
   // or could not be proven is never a reason to refuse the page: nothing it holds is read once its proof is gone
   // (items from it are dropped at the closing scan), and a read that depended on it is reported stale.
   const top=isolation=>isolation.entries.find(entry=>!entry.path.length);
   const [first,second]=[top(before),top(after)];
   return !!first&&!!second&&(!(first.count||second.count)||sameEntry(first,second))&&
     [...dependencies].every(entry=>sameEntry(entry,later.get(entry.frame)));
 };
 const selectionCurrent=selected=>!selected?.frame||proofCurrent(selected);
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

 function interactivePage(state,start,metadata={}){
   const counts={...state.counts,items:state.items.length};
   const partial=state.truncated?{reason:state.reason,hint:state.hint}:{};
   const cursor=randomUUID();
   // Allow for the largest core envelope on either the initial or cursor page.
   const envelope={...state.observed,view:state.view,revision:state.revision,
     credential_fields:counts.credential_fields,snapshot_ms:state.snapshotMs,format:"full",
     items:[],truncated:false,next_cursor:cursor,counts,render:renderReserve,...partial,...metadata};
   const end=readLimit(state.items,start,caps.bytes-bytes(envelope)+2);
   const items=state.items.slice(start,end);
   for(const item of items)if(state.pendingRefs.has(item.ref))
     state.refs.set(item.ref,state.pendingRefs.get(item.ref));
   const more=end<state.items.length;
   state.cursor=more?cursor:null;
   state.next=end;
   return {items,truncated:more||state.truncated,next_cursor:state.cursor,counts,...partial};
 }

 function textDocumentGuard(scope){
   const context={observed:scope(),documentEpoch:epoch};
   const version=frameVersion(page,main);
   const response=textResponse?.();
   return ()=>inScope(context,scope)&&version===frameVersion(page,main)&&response===textResponse?.();
 }

 async function observeText(input,scope){
   const current=textDocumentGuard(scope);
   const previous=textPage;
   const continuing=input.revision!==undefined;
   if(continuing&&(previous?.revision!==input.revision||!previous.current()))return stale();
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   if(!current())return stale();
   if(isolation.omitted||isolation.count)return isolationUnavailable();
   const result=await readTextDocument(page,input,textResponse?.(),previous?.current()?previous:undefined);
   if(result.changed||!current())return stale();
   if(result.loading)return {status:"STILL_LOADING",data:{reason:"document_loading"}};
   // This view reads a plain text document. A web page is read with the others.
   if(result.unsupported)return {status:"SURFACE_NOT_OBSERVED",data:{reason:"not_a_text_document",use_view:"compact"}};
   const after=await protectedView();
   if(after.denial)return after.denial;
   if(!current())return stale();
   if(after.omitted||after.count||!stableIsolation(isolation,after))return isolationUnavailable();
   // Reuse the revision for repeated first-page reads of the same document.
   const same=previous?.current()&&previous.origin===result.origin&&previous.mode===result.mode;
   const revision=same?previous.revision:randomUUID();
   textPage={revision,current,origin:result.origin,mode:result.mode,source:result.source};
   return {status:"OK",data:{...scope(),view:"text",revision,...result.data}};
 }

 async function observe(input,scope,mutationProbe){
   if(input.view==="text")return observeText(input,scope);
   const {view,cursor,revision,ref,offset,table,row_cursor,limit,links,table_name:named=null,match=null,controls=false}=input;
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
   const readableFrames=()=>isolation.entries.filter(({path})=>path.length)
     .map(entry=>({frame:entry.frame,path:entry.path,current:()=>proofCurrent(entry)}));
   if(view==="interactive"||view==="compact"){
     const state=active;
     if(!live(state,scope)||state.view!==view||state.cursor!==cursor)return stale();
     const mark=await mutationProbe?.();
     const changedSince=(now)=>{
       {
         const event={kind:"cursor_stale",cause:"observation_changed",mutations:mutationDelta(state.mark,now)};
         if(!forwardDiagnostic(page,event))recordBrowserDiagnostic(page,event);
       }
       return stale();
     };
     if(mark&&!sameMutation(mark,state.mark))return changedSince(mark);
     if(!projectionCurrent(state)||!stableIsolation(state.isolation,isolation,state.dependencies))return stale();
     const metadata=readRender?{render:await readRender()}:{};
     if(mark){const after=await mutationProbe();if(!sameMutation(mark,after))return changedSince(after);}
     const denial=await finish(state.dependencies);
     if(denial)return denial;
     if(!live(state,scope)||!projectionCurrent(state))return stale();
     return {status:"OK",data:{...shown,revision:state.revision,credential_fields:isolation.count,
       ...interactivePage(state,state.next,metadata),...metadata}};
   }
   if(view==="overview"){
     const {held:found=null,overview:data}=await extractOverview(page,{hold:true}).then(read=>read.overview?read:{overview:read});
     const denial=await finish();
     if(denial){void found?.dispose().catch(()=>{});return denial;}
     const {origin}=new URL(page.url());
     // Each part of the page that scrolls by itself can be named to browser_scroll.
     if(found){
       const top=isolation.entries.find(entry=>!entry.path.length);
       if(top&&data.scroll_containers.length){
         const state=attach(scope,top);
         data.scroll_containers=await Promise.all(data.scroll_containers.map(async(item,at)=>{
           const handle=(await found.evaluateHandle(({ports},index)=>ports[index],at).catch(()=>null))?.asElement();
           if(!handle)return item;
           const ref=randomUUID();
           keepRef(state,ref,{ref:"p"+at,frame:top.frame,path:top.path,version:top.version,role:"",nameDigest:"",link:null,clickable:false,name:"",identity:{tag:null},pinned:handle,port:true});
           return {...item,ref,revision:state.revision};
         }));
       }
       void found.dispose().catch(()=>{});
     }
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
     let index=table??(row_cursor===undefined?0:previous?.table);
     // A refused continuation says why, in fixed words and counters, so that it can be told from a page that really changed.
     const refuse=(cause,now)=>{
       const event={kind:"cursor_stale",cause,mutations:now?mutationDelta(previous?.mark,now):null};
       if(!forwardDiagnostic(page,event))recordBrowserDiagnostic(page,event);
       return stale();
     };
     if(row_cursor!==undefined){
       if(!previous||!inScope(previous,scope)||previous.cursor!==row_cursor||previous.table!==index)return refuse("cursor_replaced");
       if(!live(previous,scope))return refuse("cursor_expired");
       if(!previous.next)return await scrollOn(previous,{limit,shown,counts,frames:readableFrames(),context,finish,refuse,scope});
     }
     if(row_cursor===undefined)await letGoOfTable(previous);
     const mark=await mutationProbe?.();
     if(row_cursor!==undefined&&mark&&!sameMutation(mark,previous.mark))return refuse("observation_changed",mark);
     // Nobody asked for a table: the one that holds the data is meant. table_index says which it was, other_tables what else there is.
     const chosen=table===undefined&&row_cursor===undefined&&named===null?await chooseTable(page,{frames:readableFrames()}):null;
     if(chosen)index=chosen.table;
     const frames=readableFrames();
     const result=await extractRows(page,{table:index,resume:row_cursor===undefined?null:previous.next,limit,frames,named,match,unread:isolation.omitted??0,hold:true,controls:controls||!!match,marks:true});
     const {holder,held}=result;
     let {resume}=result,stands=mark;
     delete result.holder;delete result.held;delete result.resume;
     try{
     if(named!==null&&result.status==="OK")index=result.table_index;
     const afterMark=await mutationProbe?.();
     const end=result.status==="OK"&&result.end_unseen&&held&&(!mark||sameMutation(mark,afterMark))?await seeEnd(held):null;
     // More came behind rows that stay as they are: a table that is read in parts goes on there.
     if(end?.came&&row_cursor!==undefined&&!match&&end.last!==null){
       const grown=await mutationProbe?.();
       if(await held.evaluate(lastGiven).catch(()=>null)===end.last){resume=result.onward;stands=grown??mark;}
     }
     const denial=await finish();
     if(denial)return denial;
     if(row_cursor!==undefined&&!live(previous,scope))return refuse("cursor_expired");
     if(mark&&!sameMutation(mark,afterMark))return row_cursor===undefined?stale():refuse("changed_while_reading",afterMark);
     if((named!==null||match)&&result.status!=="OK"){
       const {status,reason,...known}=result;
       return {status:status==="NOT_FOUND"?"TARGET_NOT_FOUND":status,data:{reason:reason+(status==="TARGET_AMBIGUOUS"?"_ambiguous":"_not_found"),...known}};
     }
     if(result.status!=="OK")return row_cursor===undefined?result:refuse("rows_unreadable");
     const {status,cursor:_position,next_cursor:_next,marks=[],order="",offered=[],next_offered,scrolls,next_place,end_unseen=false,onward,...data}=result;
     if(end_unseen){
       // More came when the end was looked at: it is read on as a table that draws its rows while it is scrolled.
       if(end?.came&&row_cursor===undefined&&!match)Object.assign(data,{virtualized:true,paging:{kind:"virtual"}});
       delete data.incomplete_because;
       Object.assign(data,standingExtent({...data,left:!!resume,missed:!!match&&data.matched>data.rows.length,unread:data.frames_unread,
         end_unseen:!end,came:end?.came&&!data.virtualized&&!resume,fetching:end?.pending}));
     }
     // A row that was asked for by its value can be pointed at: to read it as a region, to scroll to it, and to take its picture.
     if(match)Object.assign(data,await holdRows(data.rows,held,holder??page,scope,data.frame??[],match.value));
     const entry=isolation.entries.find(candidate=>sameScope(candidate.path,data.frame??[]));
     Object.assign(data,await offerFromTable({data,offered,next_offered,next_place,held,entry,scope,revision:data.revision}));
     // A table that draws its rows while it is scrolled goes on by scrolling it: its place, and which rows were given, are kept here.
     let virtual=previous?.virtual&&row_cursor!==undefined?previous.virtual:null;
     if(!virtual&&scrolls&&data.virtualized&&!match&&held){
       const port=(await held.evaluateHandle(({port})=>port).catch(()=>null))?.asElement(),place=await port?.evaluate(scrollState).catch(()=>null);
       // The table itself as well: what scrolls it can hold another one beside it.
       const own=port&&place?(await held.evaluateHandle(({table})=>table).catch(()=>null))?.asElement():null;
       if(own)virtual={port,own,top:place.top,scale:place.scale,rows:givenRows(),collected:0,gaps:0,columns:JSON.stringify(data.columns),order,started:false,total:data.paging?.total,paging:data.paging};
     }
     if(virtual){virtual.rows.fresh(marks,virtual.top,virtual.scale);virtual.collected+=data.rows.length;}
     const token=resume||virtual?randomUUID():null;
     rowPage={...context,cursor:token,next:resume??null,table:index,mark:stands,virtual,limit};
     if(virtual)Object.assign(data,{collected:virtual.collected,next_step:"pass row_cursor to go on: Reach scrolls this table by itself, gives only rows that were not given yet, and puts it back at the end"});
     else if(otherPages(data.paging))data.next_step=wayOn(data.paging);
     else if(!data.complete&&!resume&&!match)data.next_step="it is not sure that these are all rows (incomplete_because): wait a moment and read rows again";
     return {status,data:{...shown,...data,...(chosen?.others.length?{other_tables:chosen.others}:{}),row_cursor:token,truncated:!data.complete,
       counts:{...counts,tables:data.tables,rows:data.total_rows??data.paging.total_at_least}}};
     }finally{await held?.dispose().catch(()=>{});}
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
     // What a lookup found is known by its place and is the very element it found, not by a reference of a page snapshot.
     target=source.selected.locator??refLocator(source.selected.ref,source.selected.frame);
     if(await target.count()!==1||!await target.isVisible()||
        source.selected.pinned&&!await target.evaluate((node,pin)=>node===pin,source.selected.pinned)||
        !await stillHolds(source.selected))return stale();
   }
   const continuing=!region&&revision!==undefined;
   let result;
   try{
     // The initial region view retains its existing link projection.
     result=await extractContent(target,{offset,revision:continuing?previous.digest:null,scoped:!!source,links:region||links,
       frames:source?[]:readableFrames(),unread:source?0:isolation.omitted??0});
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


 // References are given out by more than one kind of answer. While what was observed last still holds, further ones join it, so that the
 // references a caller already has go on working.
 function attach(scope,entry){
   if(active&&live(active,scope)&&active.dependencies){active.dependencies.add(entry);return active;}
   const previous=active;
   active={revision:randomUUID(),observed:scope(),documentEpoch:epoch,refs:new Map(),view:"rows",items:[],frameRefs:new Map(),snapshotMs:0,depthLimit:0,visitLimit:0,
     dependencies:new Set([entry]),pointFrames:null,binding:null,expires:Date.now()+caps.ttlMs};
   release(previous);
   return active;
 }
 const keepRef=(state,ref,selected)=>{state.refs.set(ref,selected);state.pendingRefs?.set(ref,selected);};
 // One control that was found in the page itself, as a reference that is proven again before it is used.
 async function offerControl(state,entry,handle,place,at){
   const locator=place?entry.frame.locator("css="+place):null;
   if(!locator||await locator.count()!==1||!await locator.evaluate((node,pin)=>node===pin,handle).catch(()=>false))return null;
   const node=(await locator.ariaSnapshotJSON({mode:"default",depth:1,timeout:caps.timeout}).catch(()=>[]))[0];
   if(!node||!interactive.has(node.role))return null;
   const link=node.role==="link",[identity,sources,hint,words]=await Promise.all([handle.evaluate(fastElementIdentity,identityArgs(false,link)),
     handle.evaluate(nameSources,identityArgs(false,link)),handle.evaluate(hintOf,credentialFields+",[data-secret]"),handle.evaluate(wordsOf)]);
   if(!identity||sources===null)return null;
   const rawName=node.name??"",ref=randomUUID();
   keepRef(state,ref,{ref:at,frame:entry.frame,path:entry.path,version:entry.version,role:node.role,nameDigest:digest(rawName),link:link?linkDigest(identity.href):null,
     clickable:false,name:glyphs(rawName)?"":clean(rawName),identity:{tag:identity.tag},pinned:handle,locator,expectedName:rawName,documentId:identity.documentId,sources,words,
     seenAt:{...(words.length?{among:words}:{}),...(glyphs(rawName)&&hint?{said:hint.text}:{}),box:geometry(await handle.boundingBox({timeout:caps.timeout}).catch(()=>null))},
     ...(glyphs(rawName)&&hint?{hint:hint.text}:{})});
   return ref;
 }
 // References for the controls of the rows that were read and for the pager's way on. Bounded in number and time: what has none is still
 // listed, and found by naming its row (match) or with view target.
 async function offerFromTable({data,offered,next_offered,next_place,held,entry,scope,revision}){
   if(!held||!entry||!offered.length&&!next_offered)return {};
   const until=performance.now()+1500,state=attach(scope,entry);
   const pick=async read=>(await held.evaluateHandle(read[0],read[1]).catch(()=>null))?.asElement()??null;
   const offer=async(handle,place,at)=>{
     if(!handle)return null;
     const ref=await offerControl(state,entry,handle,place,at).catch(()=>null);
     if(!ref)void handle.dispose().catch(()=>{});
     return ref;
   };
   if(next_offered){
     const ref=await offer(await pick([({next})=>next]),next_place,"next");
     data.paging.next=ref?{ref}:{};
   }
   for(const [position,{row,control,place}] of offered.slice(0,40).entries()){
     if(performance.now()>until)break;
     const ref=await offer(await pick([({offered},at)=>offered[at].node,position]),place,"c"+position);
     if(ref&&data.rows[row]?.controls?.[control])data.rows[row].controls[control].ref=ref;
   }
   return state.refs.size&&(!revision||state.revision===revision)?{revision:state.revision}:{};
 }
 // Goes to the end of what a table stands in and back: rows that only come when somebody gets there are no longer missed. What the page asks
 // for there is waited for, for a moment. Null when the end could not be seen.
 async function seeEnd(held){
   const port=(await held.evaluateHandle(({port})=>port).catch(()=>null))?.asElement();
   if(!port)return null;
   const asked=watchRequests(),last=await held.evaluate(lastGiven).catch(()=>null);
   try{
     let end=await port.evaluate(goToEnd).catch(()=>null);
     if(!end?.connected)return null;
     const {top,was}=end;
     if(!end.came&&await asked.over(Math.min(2000,callTimeLeft()-500))!==0)end={...await port.evaluate(goToEnd,{again:was}).catch(()=>end),pending:asked.open()>0};
     else if(!end.came&&asked.any())end=await port.evaluate(goToEnd,{again:was}).catch(()=>end);
     if(!callEnded())await port.evaluate(putBack,{top}).catch(()=>{});
     return {...end,last};
   }finally{asked.stop();await port.dispose().catch(()=>{});}
 }
 // The last row that was read: where it stands and what it says. It is null when it is not there any more.
 const lastGiven=({table,elements})=>{const row=elements.at(-1);return row?.isConnected?[...table.querySelectorAll("tr,[role=row],.ag-row")].indexOf(row)+"|"+row.textContent:null;};
 // What the page asks of its server from now on.
 function watchRequests(){
   const open=new Set();let any=false,lately=false;
   const begun=request=>{if(["xhr","fetch"].includes(request.resourceType())){open.add(request);any=lately=true;}},done=request=>open.delete(request);
   page.on?.("request",begun);page.on?.("requestfinished",done);page.on?.("requestfailed",done);
   return {any:()=>any,open:()=>open.size,since:()=>{const asked=lately;lately=false;return asked||open.size>0;},
     over:async limit=>{for(const until=performance.now()+limit;open.size&&performance.now()<until&&!callEnded();)await new Promise(resolve=>setTimeout(resolve,40));return open.size;},
     stop:()=>{page.off?.("request",begun);page.off?.("requestfinished",done);page.off?.("requestfailed",done);}};
 }
 // What was scrolled to read a table is put back where the person had it.
 // It is done before the answer is given. What somebody else has scrolled since, and a page a person has taken over, stay as they are.
 async function letGoOfTable(state){
   const virtual=state?.virtual;
   if(!virtual?.port)return;
   const {port,top,left}=virtual;
   virtual.port=null;
   await virtual.own.dispose().catch(()=>{});
   if(!callEnded())await port.evaluate(putBack,{top,left}).catch(()=>{});
   await port.dispose().catch(()=>{});
 }
 // The next rows of a table that only draws those in view. It is scrolled a step at a time with an overlap, so that a row that was passed
 // over is noticed, and a row is given once, however often it is drawn.
 async function scrollOn(previous,{limit=previous.limit??50,shown,counts,frames,context,finish,refuse,scope}){
   const {virtual}=previous,until=performance.now()+6000,rows=[];
   let ended=false,stopped=null,last=null,quiet=0,same=false;
   if(!virtual?.port)return refuse("cursor_replaced");
   const changed=async reason=>{await letGoOfTable(previous);rowPage=null;return {status:"STALE_REFERENCE",data:{reason,collected:virtual.collected,complete:false}};};
   const waiting=virtual.waiting??[],asked=watchRequests();
   try{
   virtual.waiting=[];
   const take=found=>{for(const row of found)if(rows.length<limit)rows.push(row);else virtual.waiting.push(row);};
   take(waiting);
   while(rows.length<limit&&!ended){
     if(callEnded()||performance.now()>until)break;
     const first=!virtual.started&&virtual.top>4;
     asked.since();
     const step=await virtual.port.evaluate(stepPort,{start:first}).catch(()=>null);
     virtual.started=true;
     if(step){virtual.left=step.after;virtual.pending=step.pending;virtual.bottom=step.at_end;}
     if(!step?.connected||!inScope(previous,scope))return changed("table_replaced");
     last=await extractRows(page,{table:previous.table,limit:rowLimits.max,frames,marks:true,hold:!same});
     // A page can draw more rows than one look takes: all of them are taken before the table is scrolled on.
     while(last.status==="OK"&&last.resume&&!callEnded()&&performance.now()<until){
       const rest=await extractRows(page,{table:previous.table,limit:rowLimits.max,frames,marks:true,resume:last.resume});
       if(rest.status!=="OK"){last.incomplete="unread";break;}
       last={...rest,held:last.held,rows:[...last.rows,...rest.rows],marks:[...last.marks,...rest.marks]};
     }
     // The table that is read now has to be the one that is scrolled: another one can have taken its number since the last call.
     if(!same&&last.status==="OK"){
       same=await last.held.evaluate(({table},own)=>table===own,virtual.own).catch(()=>false);
       await last.held.dispose().catch(()=>{});
       if(!same)return changed("table_replaced");
     }
     if(last.status!=="OK"||last.order!==virtual.order||JSON.stringify(last.columns)!==virtual.columns||virtual.total!==undefined&&last.paging?.total!==virtual.total)return changed("table_changed");
     // A control that leads on can be drawn only when the end comes into view.
     if(virtual.paging?.kind==="virtual"&&["more","unclear"].includes(last.paging?.kind))virtual.paging=last.paging;
     virtual.moving||=JSON.stringify(last.paging?.shown)!==JSON.stringify(virtual.paging?.shown);
     const fresh=virtual.rows.fresh(last.marks,step.after,step.scale).map(at=>last.rows[at]);
     // Nothing of what was given before is still drawn: rows may lie between.
     if(virtual.rows.apart&&!first)virtual.gaps++;
     take(fresh.map(row=>({...row,row_index:virtual.numbered=(virtual.numbered??virtual.collected-1)+1})));
     // Rows that were drawn before they came into view bring nothing new when they do.
     quiet=fresh.length||step.filled&&step.after!==step.before?0:quiet+1;
     // The bottom of a table that says it is still fetching is not its end yet.
     const end=step.at_end&&!step.grew&&!step.pending&&!fresh.length&&!last.resume&&!last.incomplete;
     // Nor is it while the page asks its server for something that it began to ask for there.
     if(end&&!asked.since())ended=true;
     else if(end&&quiet<4)virtual.pending=await asked.over(Math.min(1500,until-performance.now()))>0;
     else if(virtual.rows.size>=20000){stopped="row_limit";break;}
     // Steps that bring nothing new before the end: the page may still be fetching. The caller can go on once, and is told when that brings
     // nothing either. It is never taken for the end.
     else if(quiet>=4){stopped=virtual.held?"not_advancing":"waiting_for_rows";break;}
   }
   }finally{asked.stop();}
   virtual.held=stopped==="waiting_for_rows";
   const over=ended||stopped==="row_limit"||stopped==="not_advancing",more=!over||virtual.waiting.length>0;
   if(!more)await letGoOfTable(previous);
   const denial=await finish();
   if(denial)return denial;
   virtual.collected+=rows.length;
   const {page_read:paged,...extent}=scrolledExtent({...virtual,records:virtual.collected-virtual.rows.feet,lines:virtual.collected,ended,unsure:virtual.rows.unsure,more,stopped}),full=extent.complete;
   const token=more?randomUUID():null;
   rowPage={...context,cursor:token,next:null,table:previous.table,virtual,limit};
   return {status:"OK",data:{...shown,table_index:previous.table,columns:JSON.parse(virtual.columns),rows,virtualized:true,
     paging:paged?{kind:virtual.paging.kind,...(virtual.paging.shown?Object.fromEntries(["shown","total","total_at_least"].filter(key=>key in virtual.paging).map(key=>[key,virtual.paging[key]])):{})}:{kind:"virtual",...(virtual.total===undefined?{}:{total:virtual.total})},collected:virtual.collected,
     ...(virtual.total===undefined?{[!full?"at_least":"total_rows"]:virtual.rows.size}:{total_rows:virtual.total}),gaps:virtual.gaps,
     ...extent,row_cursor:token,truncated:more||!full,rows_known_by:virtual.rows.known_by,...(full?{}:virtual.rows.unsure&&!more?{stopped:"rows_moved"}:stopped?{stopped}:{}),counts:{...counts,rows:virtual.collected},
     ...(more?{next_step:"pass row_cursor to go on"}:full?{}:paged?{next_step:"all rows that are here were read. Read rows without a cursor for the control in paging.next. Then "+ONWARD[virtual.paging.kind]}:{next_step:"some rows were not seen: read again, or name one row with match"})}};
 }

 // A table that only draws what is in view gives the same element to another row when it is scrolled or sorted. So a row is its
 // element and the value it was found by: without the value it is another row by now.
 const holdsValue=(node,value)=>node.isConnected&&node.textContent.replace(/\s+/gu," ").toLowerCase().includes(value);
 const stillHolds=async selected=>(selected.holds===undefined||
   await selected.pinned.evaluate(holdsValue,selected.holds).catch(()=>false)===true)&&
   // A control of a row belongs to that row: a table that is sorted or scrolled may give the same button to another one.
   (!selected.words?.length||JSON.stringify(await selected.pinned.evaluate(wordsOf).catch(()=>null))===JSON.stringify(selected.words));
 // References to rows a lookup by value found. Each pins the element its cells were read from (`held`), and is proven again when
 // it is used. A row that is not there as it was read is listed without a reference.
 async function holdRows(rows,held,holder,scope,path,value){
   const previous=active,frame=holder===page?page.mainFrame():holder;
   active=null;
   lastCause="superseded";
   release(previous);
   const revision=randomUUID(),refs=new Map(),out=[];
   const isolation=await protectedView();
   const entry=isolation.denial?null:isolation.entries.find(candidate=>sameScope(candidate.path,path));
   const wanted=value.replace(/\s+/gu," ").trim().toLowerCase();
   for(const [position,{place,written,...row}] of rows.entries()){
     const locator=place&&entry?frame.locator("css="+place):null;
     let handle=locator&&(await held.evaluateHandle(({elements},at)=>elements[at],position).catch(()=>null))?.asElement();
     if(handle&&(await locator.count().catch(()=>0)!==1||!await locator.evaluate((node,pin)=>node===pin,handle).catch(()=>false))){
       void handle.dispose().catch(()=>{});
       handle=null;
     }
     // A value that is not written in the row (an icon's name) cannot be asked for again; the element itself still is.
     const holds=written?wanted:undefined;
     if(handle&&written&&!await handle.evaluate(holdsValue,wanted).catch(()=>false)){
       void handle.dispose().catch(()=>{});
       out.push(row);
       continue;
     }
     const identity=await handle?.evaluate(fastElementIdentity,{selector:credentialFields,generic:false,link:false}).catch(()=>null);
     const sources=identity?await handle.evaluate(nameSources,{selector:credentialFields,generic:false,link:false}).catch(()=>null):null;
     if(!identity||sources===null){void handle?.dispose().catch(()=>{});out.push(row);continue;}
     const ref=randomUUID();
     refs.set(ref,{ref:"r"+row.row_index,frame:entry.frame,path:entry.path,version:entry.version,role:"row",nameDigest:digest(""),link:null,
       clickable:false,name:"",identity:{tag:identity.tag},pinned:handle,holds,locator,expectedName:"",documentId:identity.documentId,sources});
     out.push({...row,ref});
   }
   active={revision,observed:scope(),documentEpoch:epoch,refs,view:"rows",items:[],frameRefs:new Map(),snapshotMs:0,depthLimit:0,visitLimit:0,
     dependencies:new Set(entry?[entry]:[]),pointFrames:null,binding:null,expires:Date.now()+caps.ttlMs};
   return {rows:out,revision};
 }

 // Target-specific observation. One control is named by role, exact accessible name, frame and, when the page needs
 // it, a named container, and the whole of that scope is searched, so the answer does not depend on how large the
 // page is or on whether a full observation would have been cut off. Exactly one match becomes an ordinary reference
 // (the same kind a dense projection retains: it pins the element and is proven again at action time, including that
 // the role and name are still unique). None, or a scope that cannot be proven, returns nothing to act on; several
 // return a few distinguishable candidates, each of which is a reference too. Nothing is ever chosen among matches.
 async function locate({role,name,frame:framePath=[],within=null},scope){
   baselineMainDocument(page);
   const previous=active;
   active=null;
   lastCause="superseded";
   release(previous);
   const revision=randomUUID(),observed=scope(),documentEpoch=epoch;
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   const {entries,count}=isolation;
   const current=()=>epoch===documentEpoch&&sameScope(scope(),observed);
   // A page that does not answer must not hold the observation: every read of one element is bounded like the projection
   // reads. A search of the whole page grows with the page, so it may use what is left of the one budget a lookup has; a
   // search that used it up leaves the target undecided and says so.
   const lookupDeadline=performance.now()+snapshotBudgetMs;
   const bounded=(work,limit=caps.timeout)=>{
     let timer;
     return Promise.race([work,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),limit);})])
       .finally(()=>clearTimeout(timer));
   };
   const search=locator=>bounded(locator.count(),Math.max(1,lookupDeadline-performance.now())).catch(error=>{
     if(error?.message==="timeout"&&performance.now()>=lookupDeadline)return null;
     throw error;
   });
   const refuse=(status,reason,matches=0,candidates=null)=>({status,data:{reason,revision,matches,
     ...(candidates?.length?{candidates}:{})}});
   const entry=entries.find(candidate=>sameScope(candidate.path,framePath));
   if(!entry||!proofCurrent(entry))return refuse("TARGET_NOT_FOUND","frame_unavailable");
   let base=entry.frame,pictured=0;
   if(within){
     let container=namedRole(entry.frame,within.role,within.name);
     let found=await search(container);
     // A row is known to a person by a value in it, and rarely by all of its text.
     if(found===0&&within.role==="row"){
       const cell=["cell","gridcell","rowheader"].map(kind=>namedRole(entry.frame,kind,within.name)).reduce((left,right)=>left.or(right));
       container=entry.frame.getByRole("row").filter({has:cell});
       found=await search(container);
     }
     if(found===null)return refuse("TARGET_AMBIGUOUS","lookup_deadline");
     if(found!==1)return refuse(found?"TARGET_AMBIGUOUS":"TARGET_NOT_FOUND",found?"scope_ambiguous":"scope_not_found",found);
     base=container;
   }
   const pattern=namePattern(name);
   let locator=namedRole(base,role,name);
   // Controls that carry the requested name, offered or not: a name shared with a control that is never offered (a
   // credential or hidden field) is still not unique, so it is never resolved to the other one.
   const exact=locator,named=await search(exact);
   if(named===null)return refuse("TARGET_AMBIGUOUS","lookup_deadline");
   // Ligature candidates need an exact normalized comparison against their actual ARIA name below.
   const hasIcons=entry.frame.locator("span,i,[role=img]");
   // What only holds text has no name made of an icon font. On a page of thousands of cells that question alone used the whole budget.
   const iconsPossible=textRoles.has(role)?0:await search(hasIcons);
   if(iconsPossible===null)return refuse("TARGET_AMBIGUOUS","lookup_deadline");
   const iconRole=base.getByRole(role).filter({has:hasIcons});
   const longestWord=normalizeTargetName(name).split(" ").reduce((a,b)=>a.length>=b.length?a:b,"");
   const iconText=escapePattern(longestWord);
   const iconCandidates=iconRole.and(base.getByRole(role,{name:new RegExp(iconText,"u")}));
   if(iconsPossible)locator=locator.or(iconCandidates);
   if(["combobox","listbox","textbox","slider"].includes(role))locator=locator.or(base.getByRole(role,{name:"",exact:true}));
   if(role==="combobox")locator=locator.or(base.getByRole(role).and(base.locator("[title]")));
   // An icon without a name is meant by what stands for one. Which of them is looked up in the page at once: there may be hundreds.
   if(named===0&&["button","link","menuitem","tab"].includes(role)){
     const bare=base.getByRole(role,{name:/^[\s\p{Co}]*$/u});
     const wanted=normalizeTargetName(name),said=await bounded(bare.evaluateAll(hintsOf,credentialFields+",[data-secret]"),Math.max(1,lookupDeadline-performance.now())).catch(()=>[]);
     for(const [at,hint] of said.entries())if(hint&&normalizeTargetName(hint)===wanted&&++pictured<=candidateLimit+1)locator=locator.or(bare.nth(at));
   }
   // Where nothing was added to the question, its answer is known: on a page of thousands of cells it takes a second.
   const countCandidates=locator===exact?named:await search(locator);
   if(countCandidates===null)return refuse("TARGET_AMBIGUOUS","lookup_deadline");
   if(countCandidates>128)return refuse("TARGET_AMBIGUOUS","candidate_limit",countCandidates);
   let total=0;
   if(!countCandidates)return refuse("TARGET_NOT_FOUND","no_match");
   let boxes;
   try{boxes=entry.count?await bounded(entry.locator.evaluateAll(credentialGeometry,caps.nodes)):[];}
   catch{return isolationUnavailable();}
   const items=[],refs=new Map();
   const discard=result=>{
     release({refs});
     return result;
   };
   // One lookup holds the page's reads, so it shares the observation budget; candidates left unread make the result
   // undecided, never a unique match.
   let partial=false;
   try{
   for(let index=0;index<countCandidates;index++){
     if(performance.now()>=lookupDeadline){partial=true;break;}
     const one=countCandidates===1?locator:locator.nth(index);
     const handle=await one.elementHandle({timeout:caps.timeout}).catch(()=>null);
     let retained=false;
     // A candidate the page did not answer for in time is not one that does not match: the lookup stays undecided.
     const unread=()=>{partial=true;return undefined;};
     try{
       if(!handle){
         if(await search(one)!==0)partial=true;
         continue;
       }
       // Null for a credential field, anything inside one, and anything hidden: those are never offered.
       const identity=await bounded(handle.evaluate(fastElementIdentity,{selector:credentialFields,generic:false,link:role==="link"}))
         .catch(unread);
       if(!identity)continue;
       const readSources=()=>bounded(handle.evaluate(nameSources,{selector:credentialFields,generic:false,link:role==="link"})).catch(()=>null);
       const [box,before]=await Promise.all([bounded(handle.boundingBox({timeout:caps.timeout})).then(geometry,unread),readSources()]);
       // The credential rectangles are in the frame's own viewport, so the control is compared in that same space.
       const own=boxes.length?await bounded(handle.evaluate(ownRect)).catch(unread):null;
       if(!box||boxes.length&&(!own||boxes.some(credential=>sameBox(own,credential))))continue;
       const detail=boxes.length?await bounded(handle.evaluate(readProjection,detailArgs(false,false,true))).catch(unread):null;
       if(detail?.credential||boxes.length&&!detail)continue;
       // The caller supplies the name, and it was matched exactly: a name that comes from a credential field would
       // confirm a guess at its value, so such a control is never offered.
       if(boxes.length&&!detail?.safeName)continue;
       const tree=await bounded(one.ariaSnapshotJSON({mode:"ai",depth:1,timeout:caps.timeout}));
       let node=tree.find(node=>node.role===role);
       if(!node)continue;
       // This view leaves the name out when it is the text of what the control contains, and that is beyond the depth asked for
       // (a button of an icon and a label). The plain view always has it.
       if(!node.name)node=(await bounded(one.ariaSnapshotJSON({mode:"default",depth:1,timeout:caps.timeout}))).find(plain=>plain.role===role)??node;
       const rawName=node.name??"";
       if(!await bounded(one.evaluate((node,expected)=>node===expected,handle,{timeout:caps.timeout})))continue;
       const field=formFields.has(role)||role==="listbox"&&identity.tag==="select"?
         await bounded(handle.evaluate(readControl,fieldArgs(rawName))).catch(()=>null):null;
       const icons=pattern.test(rawName)?[]:await bounded(handle.evaluate(iconLigatures));
       const hint=!formFields.has(role)&&glyphs(rawName)?await bounded(handle.evaluate(hintOf,credentialFields+",[data-secret]")).catch(()=>null):null;
       const fallback=hint?.text??((!rawName||field?.named_by_value)&&(field?.fallback||field?.hint));
       if(!sameName(normalizeTargetName(fallback||rawName,icons),name)&&!(field?.named_by_value&&sameName(normalizeTargetName(rawName,icons),name)))continue;
       total++;
       if(items.length>=candidateLimit)continue;
       const shownName=(!formFields.has(role)||field?.name)&&!hint?clean(rawName):"";
       const [enabled,after]=await Promise.all([bounded(handle.isEnabled()).catch(()=>true),readSources()]);
       const ref=randomUUID(),rowed=await bounded(handle.evaluate(wordsOf)).catch(()=>[]);
       items.push({role,depth:0,...frameField(entry.path),...(shownName?{name:shownName}:{}),box,
         ...fieldValue(field),...cutName(rawName),...(fallback?{label_hint:fallback}:{}),...(hint?{label_source:hint.source,icon_only:true}:{}),...(enabled?{}:{disabled:true}),ref});
       refs.set(ref,{ref:"t"+index,frame:entry.frame,path:entry.path,version:entry.version,role,nameDigest:digest(name),
         link:role==="link"?linkDigest(identity.href):null,clickable:false,name:shownName,identity:{tag:identity.tag},
         seenAt:{...(rowed.length?{among:rowed}:{}),...(hint?{said:hint.text}:{}),box},
         pinned:handle,locator:one,expectedName:rawName,...(hint?{hint:hint.text}:{fallback}),words:rowed,documentId:identity.documentId,
         // The role and the name were just read of this very element: a call that acts on it at once need not ask the page for
         // them again, only whether what they are computed from is still the same.
         ...(before!==null&&before===after?{sources:before}:{})});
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
   if(!items.length)return discard(partial?refuse("TARGET_AMBIGUOUS","lookup_deadline",total):refuse("TARGET_NOT_FOUND","no_match"));
   active={revision,observed,documentEpoch,refs,view:"target",items,frameRefs:new Map(),snapshotMs:0,depthLimit:0,visitLimit:0,
     dependencies:new Set([entry]),pointFrames:null,binding:null,expires:Date.now()+caps.ttlMs};
   // matches counts what is offered, never the controls that are withheld.
   if(total>1||partial||named!==1&&named!==0){
     return {status:"TARGET_AMBIGUOUS",data:{reason:partial?"lookup_deadline":"multiple_matches",revision,matches:items.length,candidates:items}};
   }
   return {status:"OK",data:{...observed,revision,view:"target",items,truncated:false,next_cursor:null,matches:1,
     counts:{items:1,credential_fields:count},credential_fields:count}};
 }

 async function snapshot(input,scope,mutationProbe){
   baselineMainDocument(page);
   const previous=active;
   active=null;
   lastCause="superseded";
   if(input.since===undefined){
     release(previous);
     return projectSnapshot(input,scope,mutationProbe,null);
   }
   try{return await projectSnapshot(input,scope,mutationProbe,previous);}
   finally{release(previous);}
 }

 async function projectSnapshot({view,since},scope,mutationProbe,previous){
   const revision=randomUUID(),observed=scope(),documentEpoch=epoch;
   // Interactive and compact both continue with next_cursor. Only interactive has the viewport-scoped answer for dense pages.
   const paged=view==="interactive"||view==="compact";
   const viewportScoped=paged&&view==="interactive";
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   const {entries,count}=isolation;
   const pointFrames=new Map(entries.map(({frame,version})=>[frame,version]));
   const binding=await readBinding();
   const comparable=previous?.items&&previous.revision===since&&previous.view===view&&previous.documentEpoch===documentEpoch&&
     Date.now()<previous.expires&&sameScope(previous.observed,observed)&&projectionCurrent(previous);
   const priorRefs=new Map(comparable?[...previous.refs].filter(([,value])=>value.path&&selectionCurrent(value))
     .map(([ref,value])=>[refKey(value.ref,value.path),{...value,opaque:ref}]):[]);
   const current=()=>epoch===documentEpoch&&sameScope(scope(),observed);
   const counts={dom_nodes:await page.evaluate(domNodeCount),credential_fields:count};
   const images=count===0?await page.evaluate(enlargedImages,credentialFields).catch(()=>[]):[];
   const imageData=Array.isArray(images)&&images.length?{images:images.map(image=>({...image,
     alt:clean(image.alt??""),title:clean(image.title??"")}))}:{};
   const imageItems=(imageData.images??[]).map(image=>({role:"img",depth:0,
     ...(image.alt||image.title?{name:image.alt||image.title}:{}),...image}));
   let snapshotMs=0;
   const fallback=async reason=>{
     recordBrowserDiagnostic(page,{snapshot_ms:snapshotMs});
     const sameBinding=sameScope(binding,await readBinding());
     const after=await protectedView();
     if(after.denial)return after.denial;
     if(!current())return {status:"SURFACE_NOT_OBSERVED"};
     if(!stableIsolation(isolation,after)||imageItems.length&&after.count)return isolationUnavailable();
     if(current()&&sameBinding)
       active={revision,observed,documentEpoch,refs:new Map(),view,binding,pointFrames,controls:await readControls(),expires:Date.now()+caps.ttlMs};
     return {status:"OK",data:{...observed,revision,view,...imageData,items:imageItems,truncated:true,reason,counts,
       credential_fields:count,next_cursor:null,hint:viewportScoped?interactiveHint:adaptiveHint,snapshot_ms:snapshotMs,
       ...(since===undefined?{}:{format:"full"})}};
   };
   let slow=viewportScoped&&slowSnapshot?.epoch===documentEpoch&&slowSnapshot.until>Date.now();
   let dense=counts.dom_nodes>denseNodeThreshold||slow;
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
   let tree;
   // An interactive read whose whole-page snapshot is out of budget is not an empty answer: the controls in view are still
   // read by the viewport-scoped DOM read, with a budget of its own, and the answer says it is scoped to the viewport.
   const degrade=()=>{
     slowSnapshot={epoch:documentEpoch,until:Date.now()+slowSnapshotMemoryMs};
     snapshotMs=Math.ceil(performance.now()-started);
     dense=true;slow=true;tree=undefined;
     projectionStarted=performance.now();
   };
   try{
     if(!dense)tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:depthLimit,timeout:snapshotBudgetMs});
   }catch(error){
     if(error?.name!=="TimeoutError"&&!imageItems.length)throw error;
     snapshotMs=Math.ceil(performance.now()-started);
     if(!viewportScoped)return fallback("snapshot_budget");
     degrade();
   }
   if(!dense){
     snapshotMs=Math.ceil(performance.now()-started);
     if(snapshotMs>snapshotBudgetMs){
       if(!viewportScoped)return fallback("snapshot_budget");
       degrade();
     }
   }
   if(view==="compact")projectionStarted=performance.now();
   recordBrowserDiagnostic(page,{snapshot_ms:snapshotMs});
   if(!dense&&(!Array.isArray(tree)||!tree.length&&imageItems.length))return fallback("snapshot_unavailable");
   if(!current())return {status:"SURFACE_NOT_OBSERVED"};
   const items=[],refs=new Map(),seen=new Set(),generics=[];
   let visited=0,total=0,// The reason a viewport answer is partial is what made it one: a whole-page snapshot that was out of budget, or a page too dense for it.
   truncated=Boolean(dense),reason=slow?"snapshot_budget":dense?"viewport_scope":"projection_limit";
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
   // What is read inside a frame is measured from that frame's own corner. A caller takes a box for a place on the screen it sees
   // (and may click there), so what is given out is moved to where the frame is.
   const placeOf=async({frame,path})=>{
     if(!path.length)return {x:0,y:0};
     let timer,owner;
     try{
       return await Promise.race([(async()=>{
         owner=await frame.frameElement();
         const [box,inset]=await Promise.all([owner.boundingBox(),owner.evaluate(node=>{
           const style=getComputedStyle(node);
           return {x:node.clientLeft+parseFloat(style.paddingLeft),y:node.clientTop+parseFloat(style.paddingTop)};
         })]);
         return box&&{x:Math.round(box.x+inset.x),y:Math.round(box.y+inset.y)};
       })(),new Promise(resolve=>{timer=setTimeout(resolve,caps.timeout,null);})]);
     }catch{return null;}finally{clearTimeout(timer);void owner?.dispose().catch(()=>{});}
   };
   const secretsOf=async({frame})=>{
     let timer;
     try{
       const found=await Promise.race([(frame.evaluate?frame:page).evaluate(readSecretsInNames,[secretTextSelector,credentialFields]),
         new Promise(resolve=>{timer=setTimeout(resolve,caps.timeout,null);})]);
       return Array.isArray(found)?found:[];
     }catch{return [];}finally{clearTimeout(timer);}
   };
   // A name that is made of what lies in the element does not carry the value of a secret field in it.
   const withoutSecrets=(value,node,{secrets})=>{
     if(typeof value!=="string"||!secrets?.length||!node.box)return value;
     let text=value.replace(/\s+/gu," ");
     for(const secret of secrets)if(secret.boxes.some(box=>sameBox(node.box,box)))text=masked(text.replaceAll(secret.text,"[withheld]"),[secret.text]);
       else if(within(node.box,secret.near))text=masked(text,[secret.text]);
     return text;
   };
   const onScreen=(box,{origin})=>box&&origin?{...box,x:box.x+origin.x,y:box.y+origin.y}:null;
   try{
     await Promise.all(entries.map(async entry=>{
       entry.origin=await placeOf(entry);
       entry.boxes=entry.count?await entry.locator.evaluateAll(credentialGeometry,caps.nodes):[];
       entry.secrets=await secretsOf(entry);
     }));
   }catch{return isolationUnavailable();}
   for(const entry of entries){
     const {path,boxes,count:fieldCount}=entry;
     if(fieldCount>boxes.length)truncated=true;
     for(const box of boxes){
       const bounds=onScreen(geometry(box),entry);
       if(bounds){
         const item={role:"textbox",credential:true,box:bounds,...frameField(path)};
         if(!append(item))break;
         itemEntries.set(item,entry);
       }
     }
   }
   let exhausted=false,ahead=null;
   // What this answer leaves out without its being off the screen: the caller learns that there is more, and of what kind.
   const notListed={frames:0,in_components:0,large:0,unreadable:0};
   const frameRefs=new Map();
   const directRead=async(locator,fn,arg)=>{
     try{return await locator.evaluate?.(fn,arg,{timeout:projectionTimeout()});}catch{return null;}
   };
   const handleRead=async(handle,fn,arg)=>{
     let timer;
     try{
       return await Promise.race([handle.evaluate(fn,arg),
         new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),projectionTimeout());})]);
     }catch{return null;}finally{clearTimeout(timer);}
   };
   const resolveFrame=async(ref,frame)=>{
     const owner=await refLocator(ref,frame).elementHandle({timeout:projectionTimeout()}).catch(()=>null);
     const child=await owner?.contentFrame().catch(()=>null);
     await owner?.dispose();
     return byFrame.get(child);
   };
   const frameWithin=(target,path)=>target.path.length===path.length+1&&path.every((index,i)=>target.path[i]===index);
   // What the projection will do with a node, decided once for the loop and for the read-ahead collector.
   // The row a control is in, by the name the snapshot gives it. Known again after the page drew the row anew.
   const rows=new WeakMap();
   (function mark(nodes,row){for(const node of Array.isArray(nodes)?nodes:[])if(plain(node)){const own=node.role==="row"?{name:typeof node.name==="string"?node.name:""}:row;if(own)rows.set(node,own);mark(node.children,own);}})(tree,null);
   const nodePlan=(node,validRef)=>{
     const {role}=node;
     const generic=role==="generic"&&node.cursor==="pointer"&&validRef;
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
         if(validRef&&Array.isArray(node.children)){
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
         const locator=refLocator(ref,frame),unnamed=actionable&&glyphs(rawName);
         if(generic){
           let both;
           const read=()=>both??=directRead(locator,readGeneric,{detail:detailArgs(unnamed,true,boxes.length>0),identity:identityArgs(true)});
           jobs.push({node,kind:"detail",run:async()=>(await read())?.detail??null});
           if(eligible&&configuredMode!=="snapshot")jobs.push({node,kind:"identity",run:async()=>(await read())?.identity??null});
         }else if(unnamed||boxes.length)
           jobs.push({node,kind:"detail",run:()=>directRead(locator,readProjection,detailArgs(unnamed,generic,boxes.length>0))});
         // A list box is a native one or not, and that decides how its choice is made.
         if(eligible&&role==="listbox"&&configuredMode!=="snapshot")
           jobs.push({node,kind:"identity",run:()=>directRead(locator,fastElementIdentity,identityArgs(false))});
         if(form)jobs.push({node,kind:"field",run:()=>directRead(locator,readControl,fieldArgs(rawName))});
         // A link is read through the handle its reference keeps. Resolved one after another these were most of the time a
         // page of links took.
         if(eligible&&role==="link")
           jobs.push({node,kind:"link",drop:read=>read?.handle.dispose().catch(()=>{}),run:async()=>{
             const handle=await locator.elementHandle({timeout:projectionTimeout()}).catch(()=>null);
             return handle&&{handle,identity:await handleRead(handle,fastElementIdentity,identityArgs(false,true))};
           }});
       }
       collectReads(below(node),entry,jobs,budget);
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
   async function project(nodes,entry,depth=0,viewportLocator=null,viewportSelector=null,batch=null){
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
       const validRef=batch!==null||typeof ref==="string"&&internalRef.test(ref);
       if(typeof ref==="string"&&!validRef)continue;
       if(depth>=depthLimit){
         if(paged&&!dense&&reason==="projection_limit")reason="projection_depth_limit";
         truncated=true;
       }
       if(role==="iframe"){
         if(validRef&&Array.isArray(node.children)){
           const early=ahead?.take(node,"frame");
           const target=early!==undefined?await early:await resolveFrame(ref,frame);
           if(!target||!frameWithin(target,path)){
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
           const locator=batch?viewportLocator:validRef?refLocator(ref,frame):null;
           // A selector resolution on a dense document costs tens of milliseconds, a read on a resolved
           // element handle almost nothing. The dense viewport projection therefore resolves each node once
           // and reads it through that handle, which is also the handle a retained reference pins. The
           // bound keeps a busy page from holding the projection beyond its own timeout.
           // The reference alone finds the element at a fixed cost; intersecting it with the control's selector costs more
           // the larger the document is. The element found is then checked against that selector, so it is still the control
           // the snapshot was taken of and not one of its descendants.
           const linked=!batch&&!viewportLocator&&candidate&&role==="link"?await ahead?.take(node,"link"):null;
           const handle=batch?batch.handle:viewportLocator&&locator?await resolveControl(locator,viewportSelector):
             candidate&&role==="link"?linked?.handle??await locator.elementHandle({timeout:projectionTimeout()}).catch(()=>null):null;
           let retained=false;
           let budgetCut=false;
           const readOnce=async(fn,arg,kind)=>{
             if(batch)return batch[kind];
             if(!handle&&!viewportLocator){
               const early=ahead?.take(node,kind);
               if(early)return await early;
               return await directRead(locator,fn,arg);
             }
             if(!handle)return null;
             if(kind==="identity"&&linked?.identity)return linked.identity;
             return handleRead(handle,fn,arg);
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
           const unnamed=actionable&&glyphs(rawName);
           const detail=locator&&(generic||unnamed||boxes.length)?
             await read(readProjection,detailArgs(unnamed,generic,boxes.length>0),"detail"):null;
           if(budgetCut){cut();return;}
           if(detail?.credential)continue;
           // What it is could not be read in time. It is left out, because it might show a credential, and the answer says that
           // something is missing.
           if(locator&&boxes.length&&!detail){notListed.unreadable++;truncated=true;continue;}
           const field=locator&&form?await read(readControl,fieldArgs(rawName),"field"):null;
           if(budgetCut){cut();return;}
           const safeRaw=!boxes.length||detail?.safeName;
           const name=!generic&&!unnamed&&safeRaw&&(!form||field?.name)?clean(form?rawName:withoutSecrets(rawName,node,entry)):"";
           const text=form?"":clean(withoutSecrets(generic?detail?.text:safeRaw||!node.box?node.text:"",node,entry)).replace(/^\p{Co}+$/u,"");
           const shownBox=onScreen(box,entry);
           const item={role,depth,...frameField(path),...(name?{name}:{}),...(text?{text}:{}),
             ...(actionable&&shownBox?{box:shownBox}:{}),...(generic?{clickable:true}:{}),
             ...(actionable&&shownBox&&outsideViewport(shownBox)?{offscreen:true}:{}),
             ...((unnamed||field?.named_by_value)&&(field?.fallback||field?.hint||detail?.label)?{label_hint:clean(field?.fallback||field?.hint||detail.label).slice(0,120),
               ...(!(field?.fallback||field?.hint)&&detail.label_source?{label_source:detail.label_source}:{})}:{}),
             ...(unnamed&&!form&&!text?{icon_only:true}:{}),
             ...(name?cutName(rawName):{}),
             ...(role==="link"&&!name&&!text&&pathHint(node.url)?{path_hint:pathHint(node.url)}:{}),
             ...fieldValue(field)};
           for(const flag of flags)if(typeof node[flag]==="boolean"||(["checked","pressed"].includes(flag)&&node[flag]==="mixed"))
             item[flag]=node[flag];
           let selected=null;
           if(candidate&&(!generic||detail)){
             const prior=priorRefs.get(batch?.prior??key);
             const snapshotLink=role==="link"?linkDigest(node.url):null;
             const nameDigest=digest(rawName);
             if(!actionable)item.capture_only=true;
             const byReference=!batch&&!viewportLocator&&!generic&&!["link","listbox"].includes(role);
             const identity=(dense||configuredMode!=="snapshot"||role==="link")?
               byReference?laterIdentity:await read(fastElementIdentity,identityArgs(generic,role==="link"),"identity"):null;
             const link=role==="link"&&identity?linkDigest(identity.href):null;
             item.ref=prior?.frame===frame&&prior.role===role&&prior.nameDigest===nameDigest&&prior.link===link?
               prior.opaque:randomUUID();
             if(budgetCut){cut();return;}
             const pinned=viewportLocator&&identity?handle:null;
             if(viewportLocator&&!pinned)continue;
             const downloadPin=role==="link"&&link!==null?handle:null;
             if(pinned||downloadPin){
               retained=true;
               if(batch)batch.retained=true;
             }
             const seenAt={...(rows.has(node)?{row:rows.get(node).name}:{}),...(detail?.words?.length?{among:detail.words}:{}),...(unnamed&&detail?.label?{said:detail.label}:{}),box};
             selected={ref,frame,path,version:entry.version,role,nameDigest,link,snapshotLink,downloadPin,seenAt,
               documentId:identity?.documentId,clickable:generic,name,identity,
               ...(pinned?{pinned,locator:viewportLocator}:{}),
               ...(identity&&safeRaw?{expectedName:rawName}:{}),
               ...(identity&&generic?{textDigest:digest(clean(detail?.text))}:{})};
             seen.add(key);
           }
           if(generic){
             if(detail?.truncated)truncated=true;
             if(selected&&item.box)generics.push({item,selected});
           }else if(!append(item,selected)){exhausted=true;return;}
           else itemEntries.set(item,entry);
           }finally{if(!batch&&handle&&!retained)void handle.dispose().catch(()=>{});}
         }
         if(!viewportLocator)await project(below(node),entry,depth+1);
       }
       if(exhausted)return;
     }
   }
   const top=entries.find(entry=>!entry.path.length);
   if(dense){
     // The page first, then the frames in view with what is left of the budget.
     const {width,height}=page.viewportSize?.()??{width:Infinity,height:Infinity};
     const inView=entries.filter(({path,origin})=>path.length&&origin&&origin.x<width&&origin.y<height);
     for(const entry of [top,...inView]){
       const own=!entry.path.length;
       if(!own&&(exhausted||remaining()<250||!proofCurrent(entry))){notListed.frames++;truncated=true;continue;}
       const prior=[...priorRefs].flatMap(([key,selected])=>selected.pinned&&selected.frame===entry.frame?
         [{key,element:selected.pinned}]:[]);
       const source=own?page:entry.frame;
       const viewport=await readDenseViewport(source,{
         selector:viewportCandidates,structural:structuralRoles,credentials:credentialFields,scanLimit:20000,targetLimit:caps.nodes,
         budgetMs:Math.min(250,remaining()),totalMs:Math.floor(remaining()/2),mixed:!!entry.count,valueLimit:controlValueOptions.limit,
         detailLimit:caps.visited,detailDepth:caps.depth,prior
       },remaining()).catch(error=>{if(own)throw error;return null;});
       if(!viewport){
         if(!own){notListed.frames++;truncated=true;continue;}
         snapshotMs=Math.ceil(performance.now()-started);
         return fallback("snapshot_budget");
       }
       notListed.in_components+=viewport.omitted.shadow;
       notListed.large+=viewport.omitted.large;
       if(viewport.ended)reason=viewport.ended==="time"?"snapshot_budget":"projection_node_limit";
       try{
         for(const row of viewport.rows){
           if(remaining()===1){reason="snapshot_budget";break;}
           const locator=source.locator(row.place);
           if(row.needs_ax){
             // Playwright resolves aria-ref against only the most recent snapshot.
             // Recheck the light-DOM credential boundary in the snapshot selector
             // itself, since the candidate path can be retargeted after the batch.
             // The path finds the element first and the boundary is then asked of that element alone: in one selector it was
             // asked of every element of the document that is a child of the same number, seconds for each control of a grid.
             // A credential field is an input, which holds no element, so there is no "inside one" to ask about.
             const credential=`:is(${credentialFields})`;
             const snapshotLocator=locator.locator(`:scope:not(${credential}, :has(${credential}))`);
             const nodes=await snapshotLocator.ariaSnapshotJSON({mode:"ai",boxes:true,depth:1,timeout:projectionTimeout()})
               .catch(()=>[]);
             await project(nodes,entry,0,locator,row.selector);
           }else{
             const prior=priorRefs.get(row.prior);
             const ref=prior?.ref?.startsWith("dense:")?prior.ref:"dense:"+randomUUID();
             await project([{...row.node,ref}],entry,0,locator,row.selector,row);
           }
           if(exhausted)break;
         }
       }catch(error){
         release({refs});
         for(const {selected} of generics)void selected.pinned?.dispose().catch(()=>{});
         throw error;
       }finally{
         for(const row of viewport.rows)
           if(!row.retained)void row.handle.dispose().catch(()=>{});
       }
     }
     snapshotMs=Math.ceil(performance.now()-started);
     recordBrowserDiagnostic(page,{snapshot_ms:snapshotMs});
   }else{
     if(readConcurrency>1){
       ahead=createReadAhead(readConcurrency);
       ahead.add(collectReads(tree,top));
     }
     try{await project(tree,top);}finally{ahead?.stop();}
   }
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
       const at=natives.findIndex(native=>native.box&&lower(item,native));
       return {item,at:at===-1?natives.length:at};
     }).sort((left,right)=>left.at-right.at);
     let next=0;
     natives.forEach((native,index)=>{
       while(next<anchored.length&&anchored[next].at<=index)items.push(anchored[next++].item);
       items.push(native);
     });
     while(next<anchored.length)items.push(anchored[next++].item);
   }
   if(imageItems.length&&!items.some(item=>item.role==="img"))
     for(const image of imageItems)append(image);
   const discard=result=>{
     release({refs});
     return result;
   };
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
   }
   const metadata=paged&&readRender?{render:await readRender()}:{};
   const controls=paged?await readControls():null;
   const sameBinding=sameScope(binding,await readBinding());
   {
     const after=await protectedView();
     if(after.denial)return discard(after.denial);
     if(!current())return discard({status:"SURFACE_NOT_OBSERVED"});
     if(!stableIsolation(isolation,after)||imageItems.length&&after.count)return discard(isolationUnavailable());
     // A credential-free frame can disappear or change while projecting.
     // Retain only items backed by the same document in both scans. Frame
     // paths in the response describe the original projection.
     const verified=new Map(after.entries.map(entry=>[entry.frame,entry]));
     let retained=0;
     for(const item of items){
       const entry=itemEntries.get(item);
       if(entry&&!sameEntry(entry,verified.get(entry.frame))){
         const selected=refs.get(item.ref);
         const handle=selected?.pinned??selected?.downloadPin;
         if(handle)void handle.dispose().catch(()=>{});
         refs.delete(item.ref);
         itemEntries.delete(item);
         truncated=true;
       }else items[retained++]=item;
     }
     items.length=retained;
   }
   if(!current())return discard({status:"SURFACE_NOT_OBSERVED"});
   notListed.frames+=isolation.omitted??0;
   const left=Object.entries(notListed).filter(([,count])=>count>0);
   if(left.length){counts.not_listed=Object.fromEntries(left);truncated=true;}
   const dependencies=new Set(itemEntries.values());
   const state={revision,observed,documentEpoch,refs,view,items,frameRefs,snapshotMs,domNodes:counts?.dom_nodes,
     depthLimit,visitLimit,dependencies,pointFrames,controls,binding:sameBinding?binding:null,expires:Date.now()+caps.ttlMs};
   let pageData={items,truncated};
   if(paged){
     state.pendingRefs=new Map(refs);
     refs.clear();
     Object.assign(state,{counts,truncated,reason,hint:dense?viewportHint:viewportScoped?interactiveHint:adaptiveHint,mark,isolation});
     pageData=interactivePage(state,0,{...imageData,...metadata});
   }else{
     Object.assign(pageData,{counts:{...counts,items:items.length},next_cursor:null,
       ...(truncated?{reason:"projection_limit",hint:adaptiveHint}:{})});
   }
   active=state;
   const data={...observed,revision,view,...pageData,...imageData,credential_fields:count,
     snapshot_ms:snapshotMs,...metadata};
   if(comparable){
     const {items:visible,...metadata}=data;
     const delta={...metadata,format:"delta",base_revision:since,...changes(previous.firstItems??previous.items,visible)};
     state.firstItems=visible;
     if(bytes(delta)<bytes(data))return {status:"OK",data:delta};
   }
   state.firstItems=pageData.items;
   return {status:"OK",data:since===undefined?data:{...data,format:"full"}};
 }

 // Looks for the control a reference meant after its element is gone, and puts it in the reference's place when it is the only one.
 async function findAgain({revision,ref},scope){
   const state=active,selected=state?.refs.get(ref),at=selected?.seenAt;
   if(!at||!live(state,scope)||state.revision!==revision||!selectionCurrent(selected)||selected.clickable||selected.role==="link"&&selected.link===null)return false;
   const {frame,role}=selected;
   try{
     let base=frame;
     if(at.among?.length){
       const all=frame.locator("tr,[role=row],.ag-row"),told=await all.evaluateAll(rowsWords),wanted=JSON.stringify(at.among);
       const same=told.flatMap((words,index)=>JSON.stringify(words)===wanted?[index]:[]);
       if(same.length!==1)return false;
       base=all.nth(same[0]);
     }else if(at.row!==undefined){
       if(!at.row)return false;
       base=frame.getByRole("row",{name:at.row,exact:true});
     }
     const within=base!==frame;
     // A named control that stands by itself keeps the strict rule: its element is the reference, and a new one is looked at anew.
     if(!within&&!at.said)return false;
     if(within&&await base.count()!==1)return false;
     let found=base.getByRole(role,at.said?{name:/^[\s\p{Co}]*$/u}:{name:selected.expectedName,exact:true});
     if(at.said){
       const said=await found.evaluateAll(hintsOf,credentialFields+",[data-secret]"),same=said.flatMap((hint,index)=>hint===at.said?[index]:[]);
       if(same.length!==1)return false;
       found=found.nth(same[0]);
     }else if(!selected.expectedName||await found.count()!==1)return false;
     const handle=await found.elementHandle({timeout:caps.timeout});
     const [identity,sources,words,box]=await Promise.all([handle.evaluate(fastElementIdentity,identityArgs(false,role==="link")),
       handle.evaluate(nameSources,identityArgs(false,role==="link")),handle.evaluate(wordsOf),handle.boundingBox({timeout:caps.timeout}).then(geometry)]);
     // Outside of a row only the place tells it from another control of the same name.
     const placed=at.box&&box&&(within||["x","y","width","height"].every(key=>Math.abs(box[key]-at.box[key])<=2));
     if(!identity||sources===null||!placed||role==="link"&&linkDigest(identity.href)!==selected.link||
        at.among?.length&&JSON.stringify(words)!==JSON.stringify(at.among)||active!==state||state.refs.get(ref)!==selected){
       void handle.dispose().catch(()=>{});
       return false;
     }
     keepRef(state,ref,{...selected,identity:{tag:identity.tag},pinned:handle,locator:found,sources,words,documentId:identity.documentId,...(at.said?{hint:at.said}:{})});
     return true;
   }catch{return false;}
 }

 async function resolve(input,scope,useElement=null,mutationProbe=null,again=false){
   const started=performance.now();
   let mode=configuredMode==="auto"?"snapshot":configuredMode;
   let reuseProof=null,entered=false;
   const use=useElement&&(found=>{entered=true;return useElement(again?{...found,data:{...found.data,rereferenced:true}}:found);});
   try{
     const answer=await resolveCurrent(input,scope,use,async (current,selected,snapshotLate=false)=>{
       if(selected.pinned)mode="fast";
       // The estimate below was wrong and the snapshot ran out of time: use the proof it would have chosen instead.
       else if(snapshotLate){if(configuredMode==="auto"&&selected.identity&&selected.expectedName!==undefined)mode="fast";}
       else if(configuredMode==="auto"){
         // Within a batch, reuse the Playwright ref from the preceding projection
         // when the document mutation proof still matches. resolveFast rechecks
         // the exact element, accessibility identity and credential boundary.
         if(mutationProbe&&selected.frame===page.mainFrame?.()&&selected.identity&&
            selected.expectedName!==undefined&&current.mark?.origin!=null&&current.mark.count>=0){
           const unchanged=async()=>sameMutation(await mutationProbe(),current.mark);
           if(await unchanged()){
             reuseProof=unchanged;
             return mode="fast";
           }
         }
         const nodes=await page.evaluate(domNodeCount);
         const estimatedMs=current.snapshotMs*Math.max(1,nodes/Math.max(1,current.domNodes));
         if(nodes>=denseNodeThreshold||estimatedMs>=Math.min(snapshotBudgetMs,caps.timeout))mode="fast";
       }
       return mode;
     },()=>reuseProof?.());
     // The page drew the control anew between the look and the action. While nothing was done with it, the one that stands in its place in
     // the same row and under the same name is it. More than one, or none, leaves the refusal as it is.
     if(!again&&!entered&&answer.status==="STALE_REFERENCE"&&["element_gone","element_changed"].includes(answer.data?.reason)&&await findAgain(input,scope)){
       const second=await resolve(input,scope,useElement,mutationProbe,true);
       return second.status==="OK"&&second.data&&!second.data.rereferenced?{...second,data:{...second.data,rereferenced:true}}:second;
     }
     return answer;
   }finally{
     recordBrowserDiagnostic(page,{resolve_ms:Math.ceil(performance.now()-started),resolve_mode:mode});
   }
 }

 async function resolveFast(selected,verified,valid){
   const locator=selected.locator??refLocator(selected.ref,selected.frame);
   if(!selected.identity||selected.expectedName===undefined)return null;
   // Not exactly one visible match: the observed element is no longer there (replaced, removed or hidden).
   // The control a lookup found has to be the only one of its name still: a second one makes the target ambiguous again.
   const found=selected.pinned&&selected.sources?Array(await locator.count()).fill(selected.pinned):await locator.elementHandles().catch(()=>null);
   if(!found)return null;
   const letGo=handle=>handle===selected.pinned?undefined:handle.dispose().catch(()=>{});
   const element=found[0];
   if(found.length!==1||!await element.isVisible()){
     await Promise.all(found.map(letGo));
     return {gone:true};
   }
   const frame=await element.ownerFrame().catch(()=>null);
   const sourcesOf=()=>element.evaluate(nameSources,{selector:credentialFields,generic:selected.clickable,link:selected.role==="link"});
   // The whole check runs once, for the element this call found. A repeat of it (before the input, and after what may have moved the
   // page) asks whether this same element is still shown and still has all that its role and name were computed from.
   let proven=element===selected.pinned&&!(selected.role==="link"&&selected.link===null)?selected.sources:undefined;
   const sameElement=async()=>{
     if(!valid()||!await stillHolds(selected))return false;
     const [shown,sources]=await Promise.all([element.isVisible(),sourcesOf()]);
     if(!shown||sources===null)return false;
     if(proven===sources)return true;
     if(!await provenElement())return false;
     proven=sources;
     return true;
   };
   const provenElement=async()=>{
     const pinned=selected.pinned??selected.downloadPin;
     if(pinned&&!await element.evaluate((node,pin)=>node===pin,pinned))return false;
     const identity=await element.evaluate(fastElementIdentity,{
       selector:credentialFields,generic:selected.clickable,link:selected.role==="link"
     });
     if(!identity||selected.identity.tag!==null&&identity.tag!==selected.identity.tag||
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
     const named=locator.and(root.getByRole(selected.role,{name:selected.expectedName,exact:true}));
     // Several controls without a name stand side by side: which one is meant is known by the element itself and by what it is called around it.
     if(selected.hint!==undefined){
       if(!pinned||(await element.evaluate(hintOf,credentialFields+",[data-secret]"))?.text!==selected.hint)return false;
     }else if(await named.count()!==1)return false;
     // The one control of this name has to be the one that was observed. Another may have taken the name over meanwhile.
     if(pinned&&selected.hint===undefined&&!await named.evaluate((node,pin)=>node===pin,pinned))return false;
     if(!selected.fallback)return true;
     const now=await element.evaluate(readControl,controlValueOptions);
     return (now?.fallback??now?.hint)===selected.fallback;
   };
   const stillCurrent=async()=>!callEnded()&&valid()&&!(await protectedView()).denial&&
     await sameElement().catch(()=>false)&&valid();
   try{
     // `verified` was read just now, so the first look asks only about the element.
     if(frame===selected.frame&&verified.entries.some(entry=>entry.frame===frame)&&
        await sameElement().catch(()=>false)&&valid())return {element,frame,locator,stillCurrent,letGo};
   }catch(error){
     await letGo(element);
     throw error;
   }
   await letGo(element);
   return null;
 }

 async function resolveCurrent({revision,ref,kind},scope,useElement,selectMode,checkReuse){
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
   if(kind==="download"&&selected?.role==="link"&&useElement){
     const element=selected.downloadPin??selected.pinned;
     const frame=selected.frame;
     const bound=()=>active===current&&current.revision===revision&&Date.now()<current.expires&&
       sameScope(scope(),current.observed)&&sameScope(before,current.observed)&&
       (frame===main||epoch===current.documentEpoch&&selectionCurrent(selected));
     if(!bound())return staleNow();
     if(!element)return staleReference("element_gone");
     if(!isolation.entries.some(entry=>entry.frame===frame))return staleReference("frame_changed");
     const matchesLink=href=>selected.link!==null&&linkDigest(href)===selected.link;
     const check=async()=>{
       if(!bound())return staleReason();
       const identity=await element.evaluate(fastElementIdentity,identityArgs(false,true)).catch(()=>null);
       if(!bound())return staleReason();
       if(!identity){
         const document=frame===main?await readBinding():null;
         return (document?document.documentId!==selected.documentId:epoch!==current.documentEpoch)?
           "document_changed":"element_gone";
       }
       if(identity.tag!=="a"||!await element.isVisible().catch(()=>false))return "element_gone";
       if(identity.documentId!==selected.documentId||frame===main&&epoch!==current.documentEpoch&&
          (await readBinding())?.documentId!==selected.documentId)return "document_changed";
       if(!matchesLink(identity.href))return "link_changed";
       return null;
     };
     const reason=await check();
     if(reason)return staleReference(reason);
     const box=geometry(await element.boundingBox({timeout:caps.timeout}).catch(()=>null));
     if(!box)return staleReference("element_gone");
     const checkLink=async()=>{
       const proof=await protectedView();
       if(proof.denial)return proof.denial;
       if(!proof.entries.some(entry=>entry.frame===frame))return staleReference("frame_changed");
       const changed=await check();
       if(changed||!bound())return staleReference(changed??staleReason());
       return await element.isEnabled().catch(()=>false)?null:{status:"FILE_TRANSFER_UNAVAILABLE"};
     };
     const denial=await checkLink();
     if(denial)return denial;
     return useElement({data:{...before,ref,role:"link",box,enabled:await element.isEnabled()},
       element,frame,checkLink,matchesLink});
   }
   if(!valid()||!selected)return staleNow();
   if(selected.port){
     if(kind!=="element"||!useElement)return {status:"INVALID_INPUT",data:{effect:"none",reason:"this_ref_is_a_scroll_container",use_tool:"browser_scroll"}};
     const element=selected.pinned,box=geometry(await element.boundingBox({timeout:caps.timeout}).catch(()=>null));
     const stillCurrent=async()=>!callEnded()&&valid()&&!(await protectedView()).denial&&await element.evaluate(node=>node.isConnected).catch(()=>false)&&valid();
     return box&&await stillCurrent()?useElement({data:{...before,ref,role:"region",box,enabled:true},element,frame:selected.frame,stillCurrent}):gone();
   }
   if(selected.handle){
     const element=selected.handle;
     const stillCurrent=async()=>!callEnded()&&valid()&&!(await protectedView()).denial&&
       await element.evaluate((node,selector)=>node.isConnected&&node.matches('input[type="file"]')&&
         !node.closest(selector),credentialFields).catch(()=>false)&&valid();
     if(!await stillCurrent())return staleNow();
     const enabled=await element.isEnabled();
     const data={...before,ref,role:"file",...(selected.name?{name:selected.name}:{}),enabled};
     return useElement?useElement({data,element,frame:page.mainFrame(),stillCurrent}):{status:"OK",data};
   }
   const byElement=async()=>{
     const target=await resolveFast(selected,isolation,valid);
     if(target?.gone)return gone();
     if(!target)return staleNow();
     const {element,stillCurrent,letGo}=target;
     try{
       const [box,current]=await Promise.all([element.boundingBox({timeout:caps.timeout}).then(geometry),stillCurrent()]);
       if(!box||!current||await checkReuse()===false)return staleNow();
       const {role,name,clickable,path}=selected;
       const data={...before,ref,role,...frameField(path),...(clickable?{clickable:true}:{}),
         ...(!formFields.has(role)&&name?{name}:{}),...(selected.hint?{label_hint:selected.hint}:{}),box,enabled:await element.isEnabled(),
         ...(!clickable&&!interactive.has(role)?{capture_only:true}:{})};
       const matchesLink=href=>selected.link!==null&&linkDigest(href)===selected.link;
       if(useElement)return await useElement({...target,data,matchesLink});
       if(formFields.has(role)||role==="listbox"&&selected.identity?.tag==="select"){
         const detail=await element.evaluate(readControl,{...controlValueOptions,options:true}).catch(()=>null);
         if(!await stillCurrent())return staleNow();
         addControlDetails(data,detail,selected);
       }
       return {status:"OK",data};
     }finally{await letGo(element);}
   };
   if(await selectMode(current,selected)==="fast")return byElement();
   // A locator-level AI snapshot replaces Playwright's current reference
   // map with just that subtree. Refresh the same page tree so resolving one
   // reference does not invalidate its siblings.
   let tree;
   try{tree=await page.ariaSnapshotJSON({mode:"ai",boxes:true,depth:current.depthLimit,timeout:caps.timeout});}
   catch(error){
     if(error?.name!=="TimeoutError")throw error;
     // A busy page, not a lost browser. Nothing has been sent yet, and the element itself can still be proven.
     if(!valid())return staleNow();
     if(await selectMode(current,selected,true)==="fast")return byElement();
     return {status:"OBSERVATION_FAILED",data:{reason:"snapshot_budget",effect:"none"}};
   }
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
       const child=find(below(node),path);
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
     const stillCurrent=async()=>!callEnded()&&valid()&&!(await protectedView()).denial&&
       await element.evaluate((node,selector)=>node.isConnected&&!node.closest?.(selector),credentialFields)&&valid();
     const frame=await element?.ownerFrame();
     const expectedFrame=frame===selected.frame&&verified.entries.some(entry=>
       entry.frame===frame);
     if(!expectedFrame||node.role!==selected.role||digest(node.name??"")!==selected.nameDigest||
        (node.role==="link"&&linkDigest(node.url)!==selected.snapshotLink)||!await stillCurrent())return staleNow();
     // ARIA child boxes use the frame viewport. ElementHandle returns coordinates in the main viewport.
     const box=selected.path.length?await element.boundingBox({timeout:caps.timeout}):node.box;
     if(!plain(box)||!["x","y","width","height"].every(key=>Number.isFinite(box[key]))||box.width<=0||box.height<=0||
        !await stillCurrent())return staleNow();
     if(selected.clickable&&node.cursor!=="pointer")return staleNow();
     const data={...before,ref,role:node.role,...frameField(selected.path),...(selected.clickable?{clickable:true}:{}),...(!formFields.has(node.role)&&selected.name?{name:selected.name}:{}),
       box:{x:box.x,y:box.y,width:box.width,height:box.height},enabled:node.disabled!==true,
       ...(!selected.clickable&&!interactive.has(node.role)?{capture_only:true}:{})};
     const matchesLink=href=>selected.link!==null&&linkDigest(href)===selected.link;
     // After an action the page may legitimately move its own address (a single-page app that writes a draft id or a route
     // into the URL as the person types). That ends the observed scope, which is what `stillCurrent` guards before acting,
     // (a same-document address change also counts as a new epoch) but it does not make a value read from this very element
     // unreliable: the element handle only answers while its document is the one it came from, and it is still connected and
     // outside every credential field. This answers only that, so a value check is not refused for it.
     const documentCurrent=async()=>active===current&&
       !(await protectedView()).denial&&await element.evaluate((node,selector)=>node.isConnected&&!node.closest?.(selector),credentialFields);
     if(useElement)return await useElement({data,element,locator,frame,stillCurrent,documentCurrent,matchesLink});
     if(formFields.has(node.role)){
       const detail=await element.evaluate(readControl,{...controlValueOptions,options:true}).catch(()=>null);
       if(!await stillCurrent())return staleNow();
       addControlDetails(data,detail,selected);
     }
     return {status:"OK",data};
   }catch(error){
     if(!valid())return staleNow();
     throw error;
   }finally{await element?.dispose();}
 }
 // Scrolls the part of the page a reference names (or the one it lies in), else the document or the largest part that scrolls.
 async function scroll({ref,revision,...how},scope){
   let handle=null,own=false;
   if(ref!==undefined){
     const state=active,selected=state?.refs.get(ref);
     if(!live(state,scope)||state.revision!==revision||!selected||!selectionCurrent(selected))return staleReference(!state?(lastCause??"not_observed"):state.revision!==revision?"superseded":"unknown_reference");
     handle=selected.pinned??selected.downloadPin??null;
     if(!handle){handle=await refLocator(selected.ref,selected.frame).elementHandle({timeout:caps.timeout}).catch(()=>null);own=true;}
     if(!handle||!await handle.evaluate(node=>node.isConnected).catch(()=>false))return staleReference("element_gone");
   }
   const isolation=await protectedView();
   if(isolation.denial)return isolation.denial;
   try{
     const args={...how,skip:credentialFields};
     return {status:"OK",data:await(handle?handle.evaluate(scrollInPage,args):page.evaluate(withHelpers(args=>scrollInPage(null,args),scrollInPage),args))};
   }finally{if(own)void handle?.dispose().catch(()=>{});}
 }
 async function resolvePoint({revision,x,y,to},scope,usePoint){
   const state=active;
   const valid=()=>active===state&&live(state,scope)&&state.revision===revision;
   const binding=state?.binding;
   const current=async()=>valid()&&!!binding?.viewport&&sameScope(binding,await readBinding())&&valid();
   if(!valid())return stalePoint(!state?(lastCause??"not_observed"):
     state.revision!==revision?"superseded":Date.now()>=state.expires?"expired":
     state.documentEpoch!==epoch?"document_changed":"scope_changed");
   if(state.view==="target")return stalePoint("viewport_observation_required");
   if(!await current())return stalePoint("viewport_changed");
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
       if(!found)return {status:"ELEMENT_NOT_ACTIONABLE",data:{reason:"no_control_at_point"}};
       if(inFrame){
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
       if(state.controls&&!await hit.evaluate(wasThere,{view:state.controls,...point}))return stalePoint();
       const nameData=await hit.evaluate(pointIdentity,credentialFields);
       const control=await hit.getProperty("control");
       let safeName;
       try{
         ({safeName}=await control.evaluate(readProjection,{selector:credentialFields,mixed:!!isolation.count}));
         safeName&&=!await control.evaluate(holdsSecret,secretTextSelector);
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
 return Object.freeze({observe,textDocumentGuard,snapshot,locate,resolve,resolvePoint,scroll,invalidate});
}
