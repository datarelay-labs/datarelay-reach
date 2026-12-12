// Product-owned DOM extractors for the adaptive observation views (overview, content, rows).
// They read text, structure and geometry only: form control values, credential fields and hidden content are
// never read, and no caller-supplied script runs. Costs are proportional to the part of the page requested
// (about 25 ms per 50 table rows measured), unlike a full accessibility snapshot of a dense page.
export const credentialSelector='input[type="password"], input[autocomplete*="password"], input[autocomplete="one-time-code"]';
export const contentPageSize=20000;
export const contentLinksDefault=false;
export const rowLimits=Object.freeze({default:50,max:200});
const skipSelector="script,style,noscript,template,input,textarea,select,option,[hidden],[aria-hidden='true'],"+credentialSelector;

// The functions below are serialized into the page; they must not close over module scope.
function pageOverview([skip,credentials]){
 const visible=element=>{
  const style=getComputedStyle(element);
  if(style.display==="none"||style.visibility==="hidden")return false;
  const box=element.getBoundingClientRect();
  return box.width>0||box.height>0||element.tagName==="BODY";
 };
 const text=element=>{
  const copy=element.cloneNode(true);
  for(const child of copy.querySelectorAll(skip))child.remove();
  return (copy.textContent??"").replace(/\s+/gu," ").trim().slice(0,160);
 };
 const all=[...document.querySelectorAll("*")];
 const count=selector=>all.filter(element=>element.matches(selector)&&visible(element)).length;
 const scroll=[];
 let scrollCapped=false;
 for(const element of all){
  if(element===document.documentElement||element===document.body)continue;
  const style=getComputedStyle(element);
  if(!/(auto|scroll)/u.test(style.overflowY)||element.scrollHeight<=element.clientHeight+4||!visible(element))continue;
  if(element.closest(skip))continue;
  if(scroll.length>=20){scrollCapped=true;break;}
  scroll.push({tag:element.tagName.toLowerCase(),role:element.getAttribute("role")||undefined,
   label:(element.getAttribute("aria-label")||element.id||"").slice(0,80)||undefined,
   scroll_top:Math.round(element.scrollTop),scroll_height:element.scrollHeight,client_height:element.clientHeight});
 }
 const root=document.scrollingElement??document.documentElement;
 const headings=[...document.querySelectorAll("h1,h2,h3,[role=heading]")].filter(element=>!element.closest(skip)&&visible(element));
 const landmarks=[...document.querySelectorAll("header,nav,main,aside,footer,[role=banner],[role=navigation],[role=main],[role=complementary],[role=contentinfo],[role=search]")]
  .filter(element=>!element.closest(skip)&&visible(element));
 return {
  title:document.title.slice(0,200),
  path:location.pathname.slice(0,300),
  headings:headings.slice(0,40)
   .map(element=>({level:Number(element.getAttribute("aria-level")||element.tagName.slice(1))||2,text:text(element)})),
  landmarks:landmarks.slice(0,20).map(element=>({role:element.getAttribute("role")||element.tagName.toLowerCase(),label:(element.getAttribute("aria-label")||"").slice(0,80)||undefined})),
  counts:{
   interactive:count("a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[role=switch],[role=combobox],[role=textbox]"),
   tables:count("table,[role=table],[role=grid],[role=treegrid]"),
   frames:document.querySelectorAll("iframe,frame").length,
   canvases:count("canvas"),
   svg:count("svg"),
   images:count("img"),
   forms:count("form"),
   credential_fields:document.querySelectorAll(credentials).length,
   dom_nodes:all.length,
   busy_regions:all.filter(element=>element.matches('[aria-busy="true"]')&&!element.closest(skip)&&visible(element)).length
  },
  scroll:{top:Math.round(root.scrollTop),height:root.scrollHeight,viewport:root.clientHeight},
  scroll_containers:scroll,
  truncated:scrollCapped||headings.length>40||landmarks.length>20
 };
}

function pageContent(root,[skip]){
 if(!root.isConnected)return null;
 if(root.closest(skip))return {text:"",links:[],links_truncated:false};
 const visible=element=>{
  for(let node=element;node&&node!==document.documentElement;node=node.parentElement){
   const style=getComputedStyle(node);
   if(style.display==="none"||style.visibility==="hidden")return false;
  }
  return true;
 };
 const blockOf=node=>{
  for(let element=node.parentElement;element;element=element.parentElement){
   const display=getComputedStyle(element).display;
   if(!display.startsWith("inline")||element===root)return element;
  }
  return root;
 };
 const lines=[],order=new Map();
 const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT,{acceptNode:node=>{
  const parent=node.parentElement;
  if(!parent||!node.nodeValue||parent.closest(skip))return NodeFilter.FILTER_REJECT;
  return NodeFilter.FILTER_ACCEPT;
 }});
 for(let node=walker.nextNode();node;node=walker.nextNode()){
  if(!visible(node.parentElement))continue;
  const block=blockOf(node);
  let entry=order.get(block);
  // Whitespace between inline siblings is kept, but whitespace alone never opens a line.
  if(!entry){
   if(!node.nodeValue.trim())continue;
   entry={block,text:""};order.set(block,entry);lines.push(entry);
  }
  entry.text+=node.nodeValue;
 }
 const out=[];
 let row=null,rowText=[];
 const flushRow=()=>{if(rowText.length)out.push(rowText.join(" | "));rowText=[];row=null;};
 for(const {block,text} of lines){
  const clean=text.replace(/\s+/gu," ").trim();
  if(!clean)continue;
  const cell=block.closest("td,th,[role=cell],[role=gridcell],[role=columnheader]");
  if(cell){
   const owner=cell.closest("tr,[role=row]");
   if(owner!==row){flushRow();row=owner;}
   rowText.push(clean);
   continue;
  }
  flushRow();
  const level=/^H([1-6])$/u.test(block.tagName)?Number(block.tagName[1]):block.getAttribute("role")==="heading"?Number(block.getAttribute("aria-level")||2):0;
  out.push(Number.isInteger(level)&&level>=1&&level<=6?"#".repeat(level)+" "+clean:block.tagName==="LI"?"- "+clean:clean);
 }
 flushRow();
 const anchors=[...(root.matches("a[href]")?[root]:[]),...root.querySelectorAll("a[href]")]
  .filter(element=>!element.closest(skip)&&visible(element));
 const links=anchors.slice(0,200).map(element=>{
  const copy=element.cloneNode(true);
  for(const child of copy.querySelectorAll(skip))child.remove();
  const text=(copy.textContent||element.getAttribute("aria-label")||"").replace(/\s+/gu," ").trim().slice(0,120);
  let href;
  try{href=new URL(element.getAttribute("href"),element.baseURI);}catch{return null;}
  if(!["https:","http:"].includes(href.protocol))return null;
  href.username="";
  href.password="";
  return text?{text,href:href.href}:null;
 }).filter(Boolean);
 return {text:out.join("\n"),links,links_truncated:anchors.length>200};
}

function pageRows([skip,credentials,{index,start,count}]){
 const visible=element=>{
  const style=getComputedStyle(element);
  return style.display!=="none"&&style.visibility!=="hidden";
 };
 const tables=[...document.querySelectorAll("table,[role=table],[role=grid],[role=treegrid]")].filter(visible);
 const table=tables[index];
 if(!table)return {status:"NOT_FOUND",tables:tables.length};
 const clean=element=>{
  if(element.closest(skip)||!visible(element))return "";
  const walker=document.createTreeWalker(element,NodeFilter.SHOW_TEXT);
  let text="";
  for(let node=walker.nextNode();node;node=walker.nextNode()){
   if(!node.parentElement.closest(skip)&&visible(node.parentElement))text+=node.nodeValue;
  }
  return text.replace(/\s+/gu," ").trim().slice(0,300);
 };
 // A cell that shows no text but carries an accessible name (an icon with a label, a title or an image alternative text)
 // is reported by that name. Nothing is inferred from an icon's shape or colour: no name, no value.
 const accessibleName=element=>{
  if(element.closest(skip)||!visible(element))return "";
  const names=[];
  const add=value=>{const text=(value??"").replace(/\s+/gu," ").trim();if(text&&!names.includes(text))names.push(text);};
  const named=node=>{
   if(node!==element&&(node.closest(skip)||!visible(node)))return;
   add(node.getAttribute("aria-label"));
   const by=node.getAttribute("aria-labelledby");
   if(by)for(const id of by.split(/\s+/u).filter(Boolean))add(document.getElementById(id)?.textContent);
   if(!names.length||node!==element){add(node.getAttribute("title"));if(node.localName==="img"||node.localName==="area"||node.getAttribute("role")==="img")add(node.getAttribute("alt"));}
   if(node.localName==="svg")add(node.querySelector(":scope > title")?.textContent);
  };
  named(element);
  for(const node of element.querySelectorAll("[aria-label],[aria-labelledby],[title],img[alt],svg"))named(node);
  return names.join(", ").slice(0,300);
 };
 const cellText=element=>clean(element)||accessibleName(element);
 const cellsOf=row=>[...row.querySelectorAll(":scope > th,:scope > td,:scope > [role=cell],:scope > [role=gridcell],:scope > [role=columnheader],:scope > [role=rowheader]")]
  .map(cellText);
 const rowElements=[...table.querySelectorAll("tr,[role=row]")].filter(row=>row.closest("table,[role=table],[role=grid],[role=treegrid]")===table&&visible(row));
 // The header is what the markup declares: a row of column headers (th that does not head a row, or role=columnheader), or
 // else the first row of a thead. A body row whose first cell is a row header (th scope=row) is data, and a table that
 // declares no header has none: its first row stays a data row.
 const isColumnHeader=cell=>cell.matches("[role=columnheader]")||cell.localName==="th"&&cell.getAttribute("scope")!=="row"&&cell.getAttribute("role")!=="rowheader";
 const head=rowElements.find(row=>[...row.children].some(isColumnHeader))??rowElements.find(row=>row.parentElement?.localName==="thead");
 const body=rowElements.filter(row=>row!==head);
 const declared=Number(table.getAttribute("aria-rowcount"));
 const total=body.length;
 const slice=body.slice(start,start+count).map((row,offset)=>({row_index:start+offset,cells:cellsOf(row)}));
 return {
  status:"OK",
  table_index:index,tables:tables.length,
  caption:clean(table.querySelector("caption")??document.createElement("i")).slice(0,200)||undefined,
  columns:head?cellsOf(head):[],
  rows:slice,
  rendered_rows:total,
  total_rows:Number.isFinite(declared)&&declared>0?Math.max(declared-(head?1:0),total):total,
  virtualized:Number.isFinite(declared)&&declared>total+(head?1:0)
 };
}

const revisionOf=async text=>{
 const {createHash}=await import("node:crypto");
 return createHash("sha256").update(text,"utf8").digest("hex").slice(0,16);
};

export async function extractOverview(target){
 return target.evaluate(pageOverview,[skipSelector,credentialSelector]);
}

// Revision-checked text pagination (same contract as the existing Web MCP: revision, offset, next_offset, complete).
export async function extractContent(target,{offset=0,limit=contentPageSize,revision=null,scoped=false,links:includeLinks=contentLinksDefault}={}){
 if(!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(limit)||limit<1||limit>contentPageSize)return {status:"INVALID_INPUT"};
 const result=scoped?
  await target.evaluate(pageContent,[skipSelector],{timeout:2000}):
  await target.locator("body").evaluate(pageContent,[skipSelector],{timeout:2000});
 if(!result)return {status:"STALE_REFERENCE"};
 const {text,links,links_truncated}=result;
 // Links remain part of the revision even when the response omits them.
 const current=await revisionOf(JSON.stringify([text,links,links_truncated]));
 if(revision!==null&&revision!==current)return {status:"REVISION_CHANGED",revision:current,total_chars:text.length};
 if(offset>text.length)return {status:"INVALID_OFFSET",revision:current,total_chars:text.length};
 const end=Math.min(text.length,offset+limit);
 return {status:"OK",revision:current,offset,next_offset:end<text.length?end:null,complete:end>=text.length,total_chars:text.length,
  text:text.slice(offset,end),...(includeLinks&&offset===0?{links,links_truncated}:{})};
}

export async function extractRows(target,{table=0,cursor=0,limit=rowLimits.default}={}){
 if(![table,cursor,limit].every(Number.isSafeInteger)||table<0||cursor<0||limit<1||limit>rowLimits.max)return {status:"INVALID_INPUT"};
 const result=await target.evaluate(pageRows,[skipSelector,credentialSelector,{index:table,start:cursor,count:limit}]);
 if(result.status!=="OK")return result;
 const next=cursor+result.rows.length;
 return {...result,cursor,next_cursor:next<result.rendered_rows?next:null,complete:next>=result.rendered_rows&&!result.virtualized};
}
