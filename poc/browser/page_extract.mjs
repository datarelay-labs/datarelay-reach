// Product-owned DOM extractors for the adaptive observation views (overview, content, rows).
// They read text, structure and geometry only: form control values, credential fields and hidden content are
// never read, and no caller-supplied script runs. Costs are proportional to the part of the page requested
// (about 25 ms per 50 table rows measured), unlike a full accessibility snapshot of a dense page.
import {controlHint,rowWords,scrollPort} from "./control_hint.mjs";
import {tablePaging} from "./table_paging.mjs";
import {standingExtent} from "./table_extent.mjs";
import {insideSecret,isSecretField,masked,protectedWords,repeats,secretsBeside,secretTextSelector,shownText,withHelpers,withoutSecrets} from "./page_secrets.mjs";

export const credentialSelector='input[type="password"], input[autocomplete*="password"], input[autocomplete="one-time-code"]';
export const contentPageSize=20000;
export const contentLinksDefault=false;
// How long one read may hold the page's own thread. A page with a very large document is answered in part, and says so.
const HOLD_MS=1500;
export const rowLimits=Object.freeze({default:50,max:200});
const skipSelector="script,style,noscript,template,input,textarea,select,option,[hidden],[aria-hidden='true'],"+credentialSelector;

// The functions below are serialized into the page; they must not close over module scope.
function pageOverview([skip,credentials,holdMs,secrets]){
 const started=performance.now();
 let stopped=false;
 const late=()=>stopped||=performance.now()-started>holdMs;
 // The document and the open shadow trees in it: a component's own markup is part of what the person sees.
 const all=[],roots=[document];
 for(let i=0;i<roots.length;i++)for(const element of roots[i].querySelectorAll("*")){all.push(element);if(element.shadowRoot)roots.push(element.shadowRoot);}
 const select=selector=>roots.flatMap(root=>[...root.querySelectorAll(selector)]);
 const known=new WeakMap();
 const skipped=element=>{for(let node=element;node;node=node.getRootNode().host)if(node.closest(skip)||insideSecret(node,secrets,known))return true;return false;};
 const visible=element=>{
  const style=getComputedStyle(element);
  if(style.display==="none"||style.visibility==="hidden")return false;
  const box=element.getBoundingClientRect();
  return box.width>0||box.height>0||element.tagName==="BODY";
 };
 const text=element=>shownText(element,skip,secrets,known,160);
 const count=selector=>{
  let shown=0,seen=0;
  for(const element of select(selector)){
   if(++seen%64===0&&late())break;
   if(visible(element))shown++;
  }
  return shown;
 };
 const scroll=[],ports=[];
 let scrollCapped=false,looked=0;
 for(const element of all){
  if(++looked%256===0&&late())break;
  if(element===document.documentElement||element===document.body||element.scrollHeight<=element.clientHeight+4)continue;
  const style=getComputedStyle(element);
  if(!/(auto|scroll)/u.test(style.overflowY)||!visible(element))continue;
  if(skipped(element))continue;
  if(scroll.length>=20){scrollCapped=true;break;}
  scroll.push({tag:element.tagName.toLowerCase(),role:element.getAttribute("role")||undefined,
   label:(element.getAttribute("aria-label")||element.id||"").slice(0,80)||undefined,
   scroll_top:Math.round(element.scrollTop),scroll_height:element.scrollHeight,client_height:element.clientHeight,
   ...(element.scrollWidth>element.clientWidth+4&&/(auto|scroll)/u.test(style.overflowX)?{scrolls_sideways:true}:{})});
  ports.push(element);
 }
 const root=document.scrollingElement??document.documentElement;
 const headings=select("h1,h2,h3,[role=heading]").filter(element=>!skipped(element)&&visible(element));
 const landmarks=select("header,nav,main,aside,footer,[role=banner],[role=navigation],[role=main],[role=complementary],[role=contentinfo],[role=search]")
  .filter(element=>!skipped(element)&&visible(element));
 const overview={
  title:document.title.slice(0,200),
  path:location.pathname.slice(0,300),
  headings:headings.slice(0,40)
   .map(element=>({level:Number(element.getAttribute("aria-level")||element.tagName.slice(1))||2,text:text(element)})),
  landmarks:landmarks.slice(0,20).map(element=>({role:element.getAttribute("role")||element.tagName.toLowerCase(),label:(element.getAttribute("aria-label")||"").slice(0,80)||undefined})),
  counts:{
   interactive:count("a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[role=switch],[role=combobox],[role=textbox]"),
   tables:count("table,[role=table],[role=grid],[role=treegrid],.ag-root"),
   frames:select("iframe,frame").length,
   canvases:count("canvas"),
   svg:count("svg"),
   images:count("img"),
   forms:count("form"),
   credential_fields:select(credentials).length,
   dom_nodes:all.length,
   ...(roots.length>1?{shadow_trees:roots.length-1}:{}),
   busy_regions:select('[aria-busy="true"]').filter(element=>!skipped(element)&&visible(element)).length
  },
  scroll:{top:Math.round(root.scrollTop),height:root.scrollHeight,viewport:root.clientHeight},
  scroll_containers:scroll,
  truncated:stopped||scrollCapped||headings.length>40||landmarks.length>20,
  ...(stopped?{reason:"time_limit"}:{})
 };
 return {overview,ports};
}

function pageContent(root,[skip,holdMs,secrets]){
 if(!root.isConnected)return null;
 const none={text:"",links:[],links_truncated:false},known=new WeakMap();
 for(let node=root;node;node=node.parentElement??node.getRootNode().host){
  if(node.matches(skip)||getComputedStyle(node).display==="none"||insideSecret(node,secrets,known))return none;
 }
 const started=performance.now();
 const lines=[],order=new Map(),anchors=[],beside=new Map();
 let stopped=false,seen=0;
 // What the person sees, in the order it is laid out: through open shadow trees and what is slotted into them, without what is
 // not rendered (a closed disclosure), hidden, or fully transparent.
 const walk=(node,block)=>{
  if(stopped)return;
  if(++seen%512===0&&performance.now()-started>holdMs){stopped=true;return;}
  if(node.nodeType===Node.TEXT_NODE){
   if(!node.nodeValue)return;
   let entry=order.get(block);
   // Whitespace between inline siblings is kept, but whitespace alone never opens a line.
   if(!entry){
    if(!node.nodeValue.trim())return;
    entry={block,text:""};order.set(block,entry);lines.push(entry);
   }
   entry.text+=node.nodeValue;
   return;
  }
  if(node.nodeType!==Node.ELEMENT_NODE||node!==root&&(node.matches(skip)||node.matches(secrets)&&insideSecret(node,secrets,known)))return;
  const style=getComputedStyle(node);
  if(style.display==="none"||style.opacity==="0"||style.display!=="contents"&&!node.checkVisibility())return;
  if(node.matches("a[href]"))anchors.push(node);
  const inner=style.display.startsWith("inline")&&node!==root?block:node;
  const shown=style.visibility==="visible";
  const slotted=node.localName==="slot"?node.assignedNodes():[];
  for(const child of node.shadowRoot?node.shadowRoot.childNodes:slotted.length?slotted:node.childNodes)
   if(shown||child.nodeType===Node.ELEMENT_NODE)walk(child,inner);
 };
 walk(root,root);
 const out=[];
 let row=null,rowText=[];
 const flushRow=()=>{if(rowText.length)out.push(rowText.join(" | "));rowText=[];row=null;};
 for(const {block,text} of lines){
  const clean=masked(text.replace(/\s+/gu," ").trim(),secretsBeside(block,beside));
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
 const links=anchors.slice(0,200).map(element=>{
  const text=masked(shownText(element,skip,secrets,known,1000)||(element.getAttribute("aria-label")??"").replace(/\s+/gu," ").trim(),secretsBeside(element,beside)).slice(0,120);
  let href;
  try{href=new URL(element.getAttribute("href"),element.baseURI);}catch{return null;}
  if(!["https:","http:"].includes(href.protocol))return null;
  if(!text)return null;
  const safe=withoutSecrets(href.href);
  return {text,href:safe.href,...(safe.redacted?{redacted:true}:{})};
 }).filter(Boolean);
 return {text:out.join("\n"),links,links_truncated:anchors.length>200,...(stopped?{stopped}:{})};
}

function pageRows([skip,{index,start,count,named=null,match=null,resume=null,hold=false,controls:withControls=false,marks:marked=false},holdMs,secrets]){
 const began=performance.now(),known=new WeakMap();
 // One read holds the page's own thread for so long and no longer. What is left is said, and the next page of the answer goes on
 // where this one stopped.
 let stopped=false;
 const late=(limit=holdMs)=>performance.now()-began>limit;
 const tableSelector="table,[role=table],[role=grid],[role=treegrid],.ag-root";
 const rowSelector="tr,[role=row],.ag-row,.ag-header-row";
 const cellSelector="th,td,[role=cell],[role=gridcell],[role=columnheader],[role=rowheader],.ag-header-cell,.ag-cell";
 const controls='button,input,textarea,select,[role=button],[role=menu],[role=menuitem],[role=menuitemcheckbox],'+
  '[role=menuitemradio],[role=checkbox],[role=radio],[role=switch],[role=combobox]';
 const excluded=skip+","+controls+",[inert],[data-secret]";
 const displayed=new WeakMap();
 const visible=element=>{
  if(!element)return true;
  if(displayed.has(element))return displayed.get(element);
  const style=getComputedStyle(element);
  const shown=style.display!=="none"&&style.visibility!=="hidden"&&style.visibility!=="collapse"&&
   visible(element.parentElement??element.getRootNode?.()?.host);
  displayed.set(element,shown);
  return shown;
 };
 const eligible=(node,omit=excluded)=>!node.closest(omit)&&visible(node)&&!insideSecret(node,secrets,known);
 // Tables of the document first, then those inside the open shadow trees of its components.
 const roots=[document];
 for(let i=0;i<roots.length;i++)for(const element of roots[i].querySelectorAll("*"))if(element.shadowRoot)roots.push(element.shadowRoot);
 const tables=roots.flatMap(root=>[...root.querySelectorAll(tableSelector)]).filter(table=>eligible(table,skip));
 // No index: how much each table holds, for the caller to choose from.
 const choosing=index===null&&named===null;
 const normalized=text=>(text??"").replace(/\s+/gu," ").trim().slice(0,300);
 const textOf=(element,reference=false)=>{
  if(!reference&&!eligible(element))return "";
  const walker=document.createTreeWalker(element,NodeFilter.SHOW_TEXT);
  let text="";
  for(let node=walker.nextNode();node;node=walker.nextNode()){
   const parent=node.parentElement;
   // Explicitly referenced accessible text can be visually hidden, but must obey the same
   // sensitive-node and action-control exclusions.
   if(reference?!parent.closest(excluded)&&!insideSecret(parent,secrets,known):eligible(parent))text+=node.nodeValue;
  }
  return normalized(text);
 };
 // What is kept secret in the row of an element: a label anywhere in it that repeats that does not tell it either.
 const keptOf=new Map();
 let anySecret;
 const keptIn=element=>{
  anySecret??=protectedWords(table).length>0;
  return anySecret?secretsBeside(element,keptOf):[];
 };
 const open=(text,kept)=>text&&!repeats(text,kept)?text:"";
 const cellText=element=>{
  if(!eligible(element))return "";
  const text=textOf(element);
  if(text)return text;
  const kept=keptIn(element);
  const names=new Set();
  const add=value=>{const name=normalized(open(value,kept));if(name)names.add(name);};
  const named=node=>{
   if(!eligible(node))return;
   for(const attribute of ["aria-labelledby","aria-describedby"]){
    for(const id of (node.getAttribute(attribute)??"").split(/\s+/u).filter(Boolean)){
     const target=document.getElementById(id);
     if(target)add(textOf(target,true));
    }
   }
   add(node.getAttribute("aria-label"));
   add(node.getAttribute("title"));
   if(node.matches("img,area,[role=img]"))add(node.getAttribute("alt"));
   if(node.localName==="svg")add(node.querySelector(":scope > title")?.textContent);
  };
  named(element);
  for(const node of element.querySelectorAll("[aria-label],[aria-labelledby],[aria-describedby],[title],img[alt],svg"))named(node);
  return normalized([...names].join(", "));
 };
 // A value can be drawn as a button (an address that opens a menu when it is pressed). It is the only thing its cell shows, so the
 // cell is not reported as empty. Text of icon fonts is a drawing, not a value.
 const buttons="button,[role=button]",otherControls=controls.split(",").filter(control=>!buttons.split(",").includes(control)).join(",");
 const notShown=skip+","+otherControls+",[inert],[data-secret]";
 const buttonText=cell=>{
  const parts=[];
  for(const button of cell.querySelectorAll(buttons)){
   if(!eligible(button,notShown)||button.parentElement.closest(buttons))continue;
   const walker=document.createTreeWalker(button,NodeFilter.SHOW_TEXT);
   let text="";
   for(let node=walker.nextNode();node;node=walker.nextNode()){
    const parent=node.parentElement;
    if(eligible(parent,notShown)&&!/(?:^|[ _-])(?:icons?|symbols)(?:[ _-]|["',]|$)/iu.test(getComputedStyle(parent).fontFamily))text+=node.nodeValue;
   }
   const kept=keptIn(button),shown=[text.replace(/\p{Co}/gu,""),button.getAttribute("aria-label"),button.getAttribute("title")].map(name=>normalized(open(name,kept))).find(Boolean);
   if(shown)parts.push(shown);
  }
  return normalized(parts.join(", "));
 };
 // What a table is called: its caption, or what it is labelled with.
 const tableName=owner=>{
  const label=(owner.getAttribute("aria-labelledby")??"").split(/\s+/u).filter(Boolean).map(id=>document.getElementById(id)).filter(Boolean)
   .map(node=>textOf(node,true)).join(" ");
  return (owner.caption&&textOf(owner.caption)||normalized(owner.getAttribute("aria-label"))||normalized(label)).slice(0,120);
 };
 let at=index;
 if(named!==null){
  const plain=text=>normalized(text).toLowerCase(),found=tables.flatMap((owner,position)=>plain(tableName(owner))===plain(named)?[position]:[]);
  if(found.length!==1)return {status:found.length?"TARGET_AMBIGUOUS":"NOT_FOUND",tables:tables.length,
   names:tables.slice(0,64).map((owner,position)=>({table:position,name:tableName(owner)})).filter(({name})=>name),found};
  at=found[0];
 }
 const table=choosing?null:tables[at];
 if(!table&&!choosing)return {status:"NOT_FOUND",tables:tables.length};
 const cellsOf=(row,owner)=>[...row.querySelectorAll(cellSelector)].filter(cell=>cell.closest(tableSelector)===owner&&
  cell.closest(rowSelector)===row&&cell.parentElement.closest(cellSelector)?.closest(rowSelector)!==row);
 // The part of a row that is shown. A scrolling pane's row is as wide as all its columns and extends under the pinned panes
 // beside it, so its own box says nothing about where it is; the horizontal clip of the panes around it does.
 const visibleRect=(row,owner)=>{
  const box=row.getBoundingClientRect();
  let left=box.left,right=box.right;
  for(let node=row.parentElement;node;node=node===owner?null:node.parentElement){
   const style=getComputedStyle(node);
   if(style.overflowX!=="visible"){const clip=node.getBoundingClientRect();left=Math.max(left,clip.left);right=Math.min(right,clip.right);}
  }
  return right-left>0?{left,right,top:box.top,bottom:box.bottom,width:right-left,height:box.height}:box;
 };
 const readRows=owner=>{
  const read=[];
  let seen=0;
  for(const row of owner.querySelectorAll(rowSelector)){
   // Laying hands on every row is what costs most in a very large table; two thirds of the time may go into it.
   if(++seen%128===0&&late(holdMs*2/3)){stopped=true;break;}
   if(row.closest(tableSelector)!==owner||!eligible(row,skip))continue;
   const cells=cellsOf(row,owner),rect=visibleRect(row,owner);
   read.push({row,cells,pane:row.parentElement,rect,index:row.getAttribute("aria-rowindex"),
    key:row.getAttribute("data-row-key")??row.getAttribute("data-row-id")??row.getAttribute("row-id")});
  }
  return read;
 };
 const rows=choosing?[]:readRows(table);
 const isColumnHeader=cell=>cell.matches("[role=columnheader],.ag-header-cell")||
  cell.localName==="th"&&cell.getAttribute("scope")!=="row"&&cell.getAttribute("role")!=="rowheader";
 const isHeader=({row,cells})=>!!row.closest("thead")||row.matches(".ag-header-row")||
  cells.some(cell=>cell.matches("[role=columnheader],.ag-header-cell"))||
  cells.length>0&&cells.every(isColumnHeader);
 if(choosing)return {status:"OK",tables:tables.length,sizes:tables.slice(0,64).map(owner=>{
  if(late())return {rows:0,cells:0};
  const own=[...owner.querySelectorAll(rowSelector)].filter(row=>row.closest(tableSelector)===owner&&eligible(row,skip))
   .map(row=>({row,cells:cellsOf(row,owner)}));
  // Rows without a value in them (what a layout or a grid of commands is made of) are no data.
  const body=own.filter(entry=>!isHeader(entry)&&entry.cells.some(cell=>cell.textContent.trim()&&!cell.querySelector(tableSelector)));
  const wide=body.slice(0,50).reduce((most,{cells})=>Math.max(most,cells.length),0);
  const held=body.length?Math.max(body.length,Number(owner.getAttribute("aria-rowcount"))||0):0;
  const name=tableName(owner);
  return {rows:held,cells:held*wide,...(name?{name}:{})};
 })};
 const colIndex=cell=>cell.getAttribute("aria-colindex");
 const colId=cell=>cell.getAttribute("col-id")??cell.getAttribute("data-column-key");
 const sideBySide=(left,right)=>left.width>0&&right.width>0&&
  (left.right<=right.left+1||right.right<=left.left+1);
 const aligned=(left,right)=>left.height>0&&Math.abs(left.top-right.top)<=2&&Math.abs(left.height-right.height)<=2;
 const compatible=(left,right)=>left.pane!==right.pane&&
  sideBySide(left.rect,right.rect)&&aligned(left.rect,right.rect)&&
  (!left.index||!right.index||left.index===right.index)&&(!left.key||!right.key||left.key===right.key);
 // Sibling ARIA grids can be panes of one virtual table. Require both shared row
 // identity and disjoint column positions before including another grid.
 const virtualCount=table.getAttribute("aria-rowcount");
 const sourceRows=rows.slice();
 if(table.matches('[role="grid"],[role="treegrid"]')&&Number(virtualCount)>0){
  const positions=entries=>new Set(entries.filter(isHeader).flatMap(row=>row.cells.map(colIndex)).filter(Boolean));
  const columnsHere=positions(sourceRows);
  for(const peer of table.parentElement.children){
   if(peer===table||!tables.includes(peer)||!peer.matches('[role="grid"],[role="treegrid"]')||
      peer.getAttribute("aria-rowcount")!==virtualCount)continue;
   const peerRows=readRows(peer),otherColumns=positions(peerRows);
   if(!columnsHere.size||!otherColumns.size||[...otherColumns].some(index=>columnsHere.has(index)))continue;
   const body=sourceRows.filter(row=>!isHeader(row)&&(row.index||row.key));
   const peerBody=peerRows.filter(row=>!isHeader(row));
   if(!body.some(left=>peerBody.some(right=>compatible(left,right)&&
      (left.index&&left.index===right.index||left.key&&left.key===right.key))))continue;
   rows.push(...peerRows);
   for(const index of otherColumns)columnsHere.add(index);
  }
 }
 const byLeft=(left,right)=>left.rect.left-right.rect.left;
 const headers=rows.filter(isHeader);
 const lead=headers.find(({cells})=>cells.some(isColumnHeader))??headers[0];
 const headerPanes=lead?[lead,...headers.filter(row=>row!==lead&&compatible(lead,row))].sort(byLeft):[];
 const headerCells=headerPanes.flatMap(entry=>entry.cells.map(cell=>({cell,pane:entry.pane})));
 if(headerCells.every(({cell})=>colIndex(cell)))headerCells.sort((a,b)=>Number(colIndex(a.cell))-Number(colIndex(b.cell)));
 // A cell can stand for several columns and for several rows. Where one does, every cell is put in the columns it covers, or
 // all that follows it in its row would be read under the wrong heading.
 const covered=new Map();
 if(rows.some(({cells})=>cells.some(cell=>cell.colSpan>1||cell.rowSpan>1))){
  const open=new Map();
  for(const {row,cells} of rows){
   const group=row.parentElement;
   if(!open.has(group))open.set(group,[]);
   const carried=open.get(group),line=[];
   for(let column=0;column<carried.length;column++)if(carried[column]?.left>0){
    line[column]={cell:carried[column].cell,above:true};
    carried[column].left--;
   }
   let column=0;
   for(const cell of cells){
    while(line[column])column++;
    const width=Math.min(Math.max(1,cell.colSpan||1),1000),down=cell.rowSpan===0?Infinity:Math.max(1,cell.rowSpan||1);
    for(let step=0;step<width&&!line[column];step++,column++){
     line[column]={cell,above:false};
     carried[column]=down>1?{cell,left:down-1}:undefined;
    }
   }
   covered.set(row,line);
  }
 }
 const headerLines=covered.size?headers.map(({row})=>covered.get(row)).filter(Boolean):[];
 const columns=headerLines.length?
  // Headings of several levels are read from the top: "Traffic / Bytes in".
  Array.from({length:Math.max(...headerLines.map(line=>line.length))},(_,column)=>
   [...new Set(headerLines.map(line=>line[column]?.cell).filter(Boolean))].map(cellText).filter(Boolean).join(" / ").slice(0,300)):
  headerCells.map(({cell})=>cellText(cell));
 const headerBoxes=headerPanes.length>1?headerCells.map(({cell})=>cell.getBoundingClientRect()):[];
 const byPosition=cell=>{
  if(!headerBoxes.length)return undefined;
  const box=cell.getBoundingClientRect(),centre=(box.left+box.right)/2;
  const match=headerBoxes.findIndex(header=>header.left<=centre&&centre<header.right);
  return match<0?undefined:match;
 };
 const columnIds=new Map(),columnIndexes=new Map(),paneColumns=new Map();
 for(const [index,{cell,pane}] of headerCells.entries()){
  if(colId(cell))columnIds.set(colId(cell),index);
  if(colIndex(cell))columnIndexes.set(colIndex(cell),index);
  const positions=paneColumns.get(pane)??[];
  positions.push(index);
  paneColumns.set(pane,positions);
 }
 const values=(parts,cellText)=>{
  if(covered.size&&parts.length===1){
   const line=covered.get(parts[0].row)??[];
   return Array.from({length:Math.max(columns.length,line.length)},(_,column)=>line[column]?cellText(line[column].cell):"");
  }
  if(!columns.length)return parts.flatMap(({cells})=>cells.map(cellText));
  const mapped=Array(columns.length).fill("");
  let offset=0;
  for(const {cells,pane} of parts){
   for(const [index,cell] of cells.entries()){
    const column=columnIds.get(colId(cell))??columnIndexes.get(colIndex(cell))??paneColumns.get(pane)?.[index]??(parts.length===1?byPosition(cell):undefined)??offset+index;
    mapped[column]=cellText(cell);
   }
   offset+=cells.length;
  }
  return mapped;
 };
 const declared=Number(virtualCount);
 const repeatedHeader=cells=>columns.some(Boolean)&&cells.length===columns.length&&
  cells.every((value,index)=>value===columns[index]);
 const logical=[];
 const rowsByTop=new Map();
 for(const row of rows){
  if(isHeader(row))continue;
  const top=Math.floor(row.rect.top/3);
  const neighbours=[...(rowsByTop.get(top-1)??[]),...(rowsByTop.get(top)??[]),...(rowsByTop.get(top+1)??[])];
  const matching=neighbours.filter(parts=>parts.every(part=>compatible(part,row)));
  if(matching.length===1)matching[0].push(row);
  else{
   const parts=[row];
   logical.push(parts);
   const bucket=rowsByTop.get(top)??[];
   bucket.push(parts);
   rowsByTop.set(top,bucket);
  }
 }
 // Which columns of a row share one cell, so that a value given for each of them is not taken for several values.
 const mergedOf=parts=>{
  const line=covered.size&&parts.length===1?covered.get(parts[0].row)??[]:[],out=[];
  for(let column=0;column<line.length;){
   const entry=line[column];
   let end=column+1;
   while(entry&&line[end]?.cell===entry.cell)end++;
   if(entry&&(end-column>1||entry.above))out.push({columns:Array.from({length:end-column},(_,step)=>columns[column+step]||String(column+step)),
    ...(entry.above?{from_row_above:true}:{})});
   column=end;
  }
  return out;
 };
 // Whether a row holds data is decided without its buttons: a row of nothing but commands is not one.
 const readLogical=parts=>{
  const cells=values(parts.sort(byLeft),cellText);
  if(!cells.some(Boolean)||declared>0&&repeatedHeader(cells))return null;
  const whole=cells.every(Boolean)?cells:values(parts,cell=>cellText(cell)||buttonText(cell)),kept=parts.flatMap(({row})=>keptIn(row));
  return {parts,cells:kept.length?whole.map(text=>masked(text,kept)):whole};
 };
 // After the page of the answer is full, a row is only counted: whether anything is in it is known at its first value. All that is
 // written in every row used to be read for that, which took a plain table of 3,000 rows as long as there is time for counting.
 const plainRows=!(declared>0)&&!covered.size&&!columnIds.size&&!columnIndexes.size&&!headerBoxes.length;
 const holdsData=parts=>plainRows&&parts.length===1?parts[0].cells.some(cell=>cellText(cell)):readLogical(parts)!==null;
 // What can be pressed in a row, each with its name or with what stands for one. An icon that deletes and one that explains look alike
 // without it.
 const offered=[],pressable="a[href],button,summary,input[type=checkbox],input[type=radio],[role=button],[role=link],[role=menuitem],[role=checkbox],[role=switch],[aria-expanded]";
 const roleOf=node=>node.getAttribute("role")?.trim().split(/\s+/u)[0]||({a:"link",button:"button",summary:"button",input:node.type})[node.localName]||"generic";
 const controlsOf=(parts,at)=>{
  const out=[];
  for(const {row} of parts)for(const node of row.querySelectorAll(pressable)){
   if(out.length>=12||offered.length>=80)break;
   if(node.closest(tableSelector)!==table&&!rows.some(entry=>entry.row===node.closest(rowSelector))||node.closest(skip)||!visible(node)||insideSecret(node,secrets,known))continue;
   const kept=keptIn(node),label=open(node.getAttribute("aria-label"),kept);
   const text=normalized((label||open(kept.length?shownText(node,skip,secrets,known,300):node.innerText??node.textContent,kept)).replace(/\p{Co}/gu,"")).slice(0,120);
   const hint=text?null:controlHint(node,skip+",[data-secret]"),expanded=node.getAttribute("aria-expanded");
   out.push({role:roleOf(node),...(text?{name:text}:hint?{label_hint:hint.text,label_source:hint.source}:{unnamed:true}),
    ...(expanded===null?{}:{expandable:true,expanded:expanded==="true"}),...(node.matches(":disabled,[aria-disabled=true]")?{disabled:true}:{})});
   offered.push({node,row:at,control:out.length-1,place:placeOf(node)});
  }
  return out.length?{controls:out}:{};
 };
 const shaped=({parts,cells},row_index)=>{
  const merged=mergedOf(parts);
  return {row_index,cells,...(merged.length?{merged}:{}),...(withControls?controlsOf(parts,slice.length):{})};
 };
 const inFoot=row=>row.parentElement?.localName==="tfoot";
 // What a row is known by while its table is scrolled: its number, its key, what stands in it and where it stands (given_rows.mjs).
 const markOf=({parts,cells})=>({number:parts.find(part=>part.index)?.index??null,key:parts.find(part=>part.key)?.key??null,cells,
  top:parts[0].rect.top,height:parts[0].rect.height,...(inFoot(parts[0].row)?{foot:[...parts[0].row.parentElement.children].indexOf(parts[0].row)}:{})});
 const marks=[];
 // The place of an element in its document, to ask later whether it still stands there.
 const placeOf=element=>{
  const steps=[];
  for(let node=element;node?.parentElement;node=node.parentElement)
   steps.unshift(`${CSS.escape(node.localName)}:nth-child(${[...node.parentElement.children].indexOf(node)+1})`);
  return element.getRootNode()===document?[":root",...steps.slice(steps[0]?.startsWith("html")?1:0)].join(" > "):null;
 };
 // Rows are read in their order until the page of the answer is full, and counted on for a moment after that: `total` is exact
 // unless the time ran out, and then the least there is.
 const slice=[],elements=[];
 // How the page says that the table is ordered: a table that is sorted anew while it is read is another one.
 const orderOf=()=>[...table.querySelectorAll("[aria-sort]")].slice(0,64).map(node=>node.getAttribute("aria-sort")+" "+textOf(node).slice(0,80)).join("|");
 let matched,total=resume?.row??0,place=resume?.logical??0,next=null,read=0;
 const step=()=>{
  if(++read%16===0&&late(next?holdMs/3:holdMs)){stopped=true;return undefined;}
  return next?holdsData(logical[place++]):readLogical(logical[place++]);
 };
 if(match){
  const plain=text=>normalized(text).toLowerCase(),wanted=plain(match.value);
  const column=columns.flatMap((name,position)=>plain(name)===plain(match.column)?[position]:[]);
  if(column.length!==1)return {status:column.length?"TARGET_AMBIGUOUS":"NOT_FOUND",tables:tables.length,reason:"column",columns,found:column};
  matched=0;
  while(place<logical.length){
   const entry=step();
   if(entry===undefined)break;
   if(!entry)continue;
   if(plain(entry.cells[column[0]]??"")===wanted){
    matched++;
    if(slice.length<count){
     slice.push({...shaped(entry,total),place:placeOf(entry.parts[0].row),
       written:entry.parts[0].row.textContent.replace(/\s+/gu," ").toLowerCase().includes(wanted)});
     // The very element the cells were read from. Finding it again by its place could find another row after the table was sorted.
     if(hold)elements.push(entry.parts[0].row);
    }
   }
   total++;
  }
 }else while(place<logical.length){
  const entry=step();
  if(entry===undefined)break;
  if(!entry)continue;
  if(total>=start&&slice.length<count){
   if(hold)elements.push(entry.parts[0].row);
   slice.push(shaped(entry,total));
   if(marked)marks.push(markOf(entry));
   if(slice.length===count)next={logical:place,row:total+1};
  }
  total++;
 }
 if(!match&&!next&&stopped&&place<logical.length)next={logical:place,row:total};
 if(next&&!stopped&&total<=next.row)next=null;
 // The number a table tells counts the lines of its heading, and each of them has its own number: groups, columns, filters.
 const headLines=new Set(headers.map(({index})=>index).filter(Boolean)).size||(lead?1:0);
 const declaredData=declared>0?Math.max(0,declared-headLines):0;
 const filled=node=>!!node.textContent.trim()||!!node.querySelector("img,svg,canvas,input,button,video");
 // Whether the table keeps a place for rows that are not drawn. To look for them where there are none costs one more step; to miss them
 // loses rows. So each way to keep one is looked for by itself, around the first row and around the last, and any place counts that is
 // larger than what lies between rows.
 const keepsPlace=()=>{
  if(!total||!logical.length)return false;
  // The part that scrolls may lie around the table or in it, beside a header that stands still; or it is the page.
  const node=scrollPort(logical[0][0].row.parentElement),whole=node===document.scrollingElement||node===document.documentElement;
  if(!node)return false;
  const between=8,box=element=>element.getBoundingClientRect(),shown=element=>filled(element)&&box(element).height>0;
  // Around each group of rows, from the group itself to what scrolls. What was looked at for one group is not looked at again for the next.
  const seen=new Set();
  const keeps=group=>{
   for(let inner=null,around=group;around&&around!==document.body&&around!==document.documentElement;inner=around,around=around.parentElement){
    const free=(element,beside)=>{
     if(!element||filled(element)||box(element).height<=between)return false;
     // One that lies beside or over the rows, such as a cover that is shown while the table loads, keeps no place.
     return box(element).bottom<=box(beside).top+4||box(element).top>=box(beside).bottom-4;
    };
    if(inner&&(free(inner.previousElementSibling,inner)||free(inner.nextElementSibling,inner)))return true;
    if(seen.has(around))return false;
    seen.add(around);
    const children=[...around.children],style=getComputedStyle(around),first=children.findIndex(shown),last=children.findLastIndex(shown);
    if(first<0)return false;
    // Elements with nothing in them, before what is shown or after it.
    if(children.slice(0,first).some(element=>free(element,children[first]))||children.slice(last+1).some(element=>free(element,children[last])))return true;
    // Room that the element itself was given, by its padding.
    if(["paddingTop","paddingBottom"].some(name=>around.style[name]&&parseFloat(style[name])>between))return true;
    // Beside other things of the page, what is free is no place of rows any more.
    if(inner&&!table.contains(around)&&children.some(child=>child!==inner&&shown(child)))return false;
    // An element that is taller than all that stands in it. What the style of the page leaves free by itself does not count.
    const size=name=>parseFloat(style[name])||0;
    let {top:from,bottom:to}=box(around);
    if(around===node){from+=node.clientTop-node.scrollTop;to=from+node.scrollHeight;}
    else{from+=size("borderTopWidth");to-=size("borderBottomWidth");}
    let top=Infinity,bottom=-Infinity;
    for(const child of new Set([...children.slice(first,first+24),...children.slice(Math.max(first,last-23),last+1)]))if(shown(child)){
     const {top:above,bottom:below}=box(child),margin=getComputedStyle(child);
     top=Math.min(top,above-(parseFloat(margin.marginTop)||0));bottom=Math.max(bottom,below+(parseFloat(margin.marginBottom)||0));
    }
    if(to-size("paddingBottom")-bottom>between||top-from-size("paddingTop")>between)return true;
    if(around===node)break;
   }
   return false;
  };
  if([...new Set(logical.flatMap(parts=>parts.map(({row})=>row.parentElement)))].some(keeps))return true;
  const boxes=rows.filter(({row})=>row.textContent.trim()).map(({row})=>box(row)).filter(({height})=>height>0);
  return !whole&&boxes.length>0&&table.contains(node)&&node.scrollHeight>(Math.max(...boxes.map(({bottom})=>bottom))-Math.min(...boxes.map(({top})=>top)))*1.5+node.clientHeight;
 };
 const leads=tablePaging(table,skip),pager=leads?.kind==="pager"?leads:null,onPage=pager?.shown?pager.shown[1]-pager.shown[0]+1:null;
 // Whether rows are left to scroll for: the page promises more than were read as data, by a pager beside the table or on the table, or the
 // table keeps a place for them. A number that fits proves nothing: a line of totals may have made it up.
 const feet=logical.filter(parts=>inFoot(parts[0].row)&&holdsData(parts)).length,lines=stopped?logical.length:total;
 const virtualized=onPage!==null?lines>0&&onPage>lines-feet||keepsPlace():declared>0&&!pager&&declaredData>lines||keepsPlace();
 // A table without a number, at the end of something that can be scrolled on: whether it is whole is known when that end was seen.
 const endUnseen=(()=>{
  if(virtualized||stopped||next||leads||declared>0||!total||!hold)return false;
  const scroller=scrollPort(logical[0][0].row);
  if(!scroller)return false;
  const whole=scroller===document.scrollingElement||scroller===document.documentElement,from=whole?0:scroller.getBoundingClientRect().top;
  const below=scroller.scrollHeight-scroller.scrollTop-scroller.clientHeight;
  const bottom=Math.max(...logical.slice(-3).flat().map(({row})=>row.getBoundingClientRect().bottom));
  return below>1&&scroller.scrollHeight-scroller.scrollTop-(bottom-from)<=scroller.clientHeight;
 })();
 const port=hold&&(virtualized||endUnseen)&&logical.length?scrollPort(logical[0][0].row):null;
 const paging=leads?{kind:leads.kind,...(leads.shown?{shown:leads.shown,[leads.at_least?"total_at_least":"total"]:leads.total}:{}),...(leads.ended?{last_page:true}:{})}:
  virtualized?{kind:"virtual",...(declaredData>0?{total:declaredData}:{})}:{kind:"none"};
 return {
  status:"OK",
  table_index:at,tables:tables.length,...(matched===undefined?{}:{matched}),
  caption:table.caption?textOf(table.caption).slice(0,200)||undefined:undefined,
  columns,rows:slice,rendered_rows:total,
  ...(pager?.at_least?{}:{total_rows:pager?.total??(virtualized?Math.max(declaredData,total):total)}),
  virtualized,paging,...(endUnseen?{end_unseen:true,onward:{logical:place,row:total}}:{}),...(marked?{marks,order:orderOf()}:{}),...(stopped?{incomplete:"time_limit",rows_at_least:true}:{}),
  ...(next?{resume:next}:{}),...(hold?{elements,table,port,next:leads?.next??null,next_place:leads?.next?placeOf(leads.next):null,offered}:{})
 };
}

const revisionOf=async text=>{
 const {createHash}=await import("node:crypto");
 return createHash("sha256").update(text,"utf8").digest("hex").slice(0,16);
};

const contentInPage=withHelpers(pageContent,withoutSecrets,isSecretField,insideSecret,protectedWords,secretsBeside,masked,shownText);
const overviewInPage=withHelpers(pageOverview,isSecretField,insideSecret,shownText);
const rowsInPage=withHelpers(pageRows,isSecretField,insideSecret,protectedWords,secretsBeside,repeats,masked,shownText,controlHint,scrollPort,tablePaging);
const askedRows=request=>[skipSelector,request,HOLD_MS,secretTextSelector];

/** The overview, and with `hold` the things that scroll as they were found (a handle whose `ports` are in the order of the list). */
export async function extractOverview(target,{hold=false}={}){
 const args=[skipSelector,credentialSelector,HOLD_MS,secretTextSelector];
 if(!hold||!target.evaluateHandle)return (await target.evaluate(overviewInPage,args)).overview;
 const held=await target.evaluateHandle(overviewInPage,args);
 return {held,overview:await held.evaluate(({overview})=>overview)};
}

// Revision-checked text pagination (same contract as the existing Web MCP: revision, offset, next_offset, complete). `frames` are
// the page's readable child frames: their text follows the page's own, each under a line that names its frame, and one that
// cannot be read is counted, so that a page is never called complete while part of it is missing.
export async function extractContent(target,{offset=0,limit=contentPageSize,revision=null,scoped=false,links:includeLinks=contentLinksDefault,frames=[],unread=0}={}){
 if(!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(limit)||limit<1||limit>contentPageSize)return {status:"INVALID_INPUT"};
 const own=scoped?target:target.locator("body");
 const result=await own.evaluate(contentInPage,[skipSelector,HOLD_MS,secretTextSelector],{timeout:HOLD_MS+500});
 if(!result)return {status:"STALE_REFERENCE",data:{reason:"element_gone"}};
 let {text,links_truncated}=result,stopped=!!result.stopped;
 const links=[...result.links];
 for(const {frame,path,current=()=>true} of frames){
  const part=current()?await frame.locator("body").evaluate(contentInPage,[skipSelector,HOLD_MS,secretTextSelector],{timeout:HOLD_MS+500}).catch(()=>null):null;
  if(!part||!current()){unread++;continue;}
  stopped||=!!part.stopped;
  links_truncated||=part.links_truncated||links.length+part.links.length>200;
  links.push(...part.links.slice(0,Math.max(0,200-links.length)));
  if(part.text)text+=(text?"\n":"")+"[frame "+path.join(".")+"]\n"+part.text;
 }
 // Links remain part of the revision even when the response omits them.
 const current=await revisionOf(JSON.stringify([text,links,links_truncated]));
 if(revision!==null&&revision!==current)return {status:"REVISION_CHANGED",revision:current,total_chars:text.length};
 if(offset>text.length)return {status:"INVALID_OFFSET",revision:current,total_chars:text.length};
 const end=Math.min(text.length,offset+limit),last=end>=text.length;
 return {status:"OK",revision:current,offset,next_offset:last?null:end,complete:last&&!stopped&&!unread,total_chars:text.length,
  text:text.slice(offset,end),...(stopped?{incomplete:"time_limit"}:unread?{incomplete:"frame_unreadable"}:{}),
  ...(includeLinks&&offset===0?{links,links_truncated}:{})};
}

// What of a read of rows is plain data. The elements stay in the page.
const plainRows=({elements,table,port,next,offered,...plain})=>({...plain,...(offered?.length?{offered:offered.map(({node,...at})=>at)}:{}),...(next?{next_offered:true}:{}),...(port?{scrolls:true}:{})});

// Which table is meant when none is named: the one that holds the most, the first of several alike. A chart's legend, a key or a table
// that only arranges the page often stands before the data, and its rows read as data would be a wrong answer. The others are
// given with it, so that the caller can see what was left and ask for it. Null when there is nothing to choose between.
export async function chooseTable(target,{frames=[]}={}){
 const sizes=[];
 let before=0;
 for(const place of [{frame:target,path:null},...frames]){
  if(place.current?.()===false)continue;
  let found=null;
  try{found=await place.frame.evaluate(rowsInPage,askedRows({index:null}));}
  catch(error){if(!place.path)throw error;}
  if(!found||place.current?.()===false)continue;
  for(const [index,size] of found.sizes.entries())sizes.push({table:before+index,...size});
  before+=found.tables;
 }
 const held=sizes.filter(size=>size.rows>0);
 if(!held.length||sizes.length<2)return null;
 const best=held.reduce((most,size)=>size.cells>most.cells?size:most);
 return {table:best.table,others:held.filter(size=>size!==best).slice(0,8).map(({table,rows,name})=>({table,rows,...(name?{name}:{})}))};
}

// Tables are numbered through the page and then through its readable child frames. `resume` is where the page of the answer before
// this one ended, as it was given with it; `unread` counts the frames nobody could look into.
// With `hold` the answer carries `held`: the table, its rows, the controls offered in them and what it scrolls in, as they were read.
export async function extractRows(target,{table=0,cursor=0,resume=null,limit=rowLimits.default,frames=[],named=null,match=null,unread=0,hold=false,controls=false,marks=false}={}){
 cursor=resume?.row??cursor;
 if(![table,cursor,limit].every(Number.isSafeInteger)||table<0||cursor<0||limit<1||limit>rowLimits.max)return {status:"INVALID_INPUT"};
 if(named!==null||match)return extractMatched(target,{table:named===null?table:null,named,match,limit,frames,unread,hold,controls,marks});
 let result=null,before=0,total=0,at=null,held=null,holder=null;
 for(const place of [{frame:target,path:null},...frames]){
  if(place.current?.()===false)continue;
  let found=null,kept=null;
  const request=askedRows({index:result?Number.MAX_SAFE_INTEGER:table-before,start:cursor,count:limit,resume,hold,controls,marks});
  try{
   if(hold&&place.frame.evaluateHandle){kept=await place.frame.evaluateHandle(rowsInPage,request);found=await kept.evaluate(plainRows);}
   else found=await place.frame.evaluate(rowsInPage,request);
  }catch(error){if(!place.path)throw error;}
  if(!found||place.current?.()===false){await kept?.dispose().catch(()=>{});continue;}
  total+=found.tables;
  if(!result&&found.status==="OK"){result=found;at=place.path;held=kept;holder=place.frame;}
  else await kept?.dispose().catch(()=>{});
  before+=found.tables;
 }
 if(!result)return {status:"NOT_FOUND",tables:total};
 return {...result,table_index:table,tables:total,...(at?{frame:at}:{}),...(hold?{held,holder}:{}),cursor,next_cursor:result.resume?.row??null,
  ...standingExtent({...result,left:!!result.resume})};
}

// A table by its name, and the rows of it that hold one value in one column. Names and values are compared whole. Exactly one table
// is meant, wherever it is in the page; what else there is comes with a refusal, for the caller to name it better. A frame that
// could not be read may hold another one: that is said with the answer, which is then not complete.
async function extractMatched(target,{table,named,match,limit,frames,unread,hold,controls,marks}){
 let before=0,names=[],found=null;
 for(const place of [{frame:target,path:null},...frames]){
  if(place.current?.()===false){unread++;continue;}
  let part=null,held=null;
  try{
   held=await place.frame.evaluateHandle(rowsInPage,askedRows({index:named===null?table-before:null,start:0,count:limit,named,match,hold:!!match||hold,controls,marks}));
   part=await held.evaluate(plainRows);
  }catch(error){if(!place.path)throw error;}
  if(!part||place.current?.()===false){unread++;await held?.dispose().catch(()=>{});continue;}
  names.push(...(part.names??[]).map(entry=>({...entry,table:before+entry.table})));
  if(part.status==="OK"||part.reason==="column"||part.status==="TARGET_AMBIGUOUS"){
   if(found){
    await Promise.allSettled([held.dispose(),found.held.dispose()]);
    return {status:"TARGET_AMBIGUOUS",reason:"table",tables:before+part.tables,names:names.slice(0,16)};
   }
   found={part,before,path:place.path,frame:place.frame,held};
  }else await held.dispose().catch(()=>{});
  before+=part.tables;
 }
 const unseen=unread?{frames_unread:unread}:{};
 if(found&&(found.part.status!=="OK"||!match&&!hold))await found.held.dispose().catch(()=>{});
 if(!found||found.part.status!=="OK")return {...unseen,status:found?.part.status??"NOT_FOUND",reason:found?.part.reason??"table",tables:before,
  ...(found?.part.reason==="column"?{columns:found.part.columns}:{names:names.slice(0,16)})};
 const {part}=found,table_index=found.before+part.table_index;
 const {resume,...rest}=part;
 return {...rest,...unseen,...(match||hold?{held:found.held}:{}),...(!match&&resume?{resume}:{}),table_index,tables:before,...(found.path?{frame:found.path}:{}),holder:found.frame,cursor:0,
  next_cursor:match?null:resume?.row??null,
  ...standingExtent({...part,unread,left:!match&&!!resume,missed:!!match&&part.matched>part.rows.length})};
}
