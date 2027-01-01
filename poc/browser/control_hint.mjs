// controlHint calls repeats, protectedWords and isSecretField (page_secrets.mjs): whatever carries it into the page carries them too.
// In-page helpers that say what a control is called when it has no name of its own, and how a table goes on. They are written into the
// page with whatever calls them (withHelpers) and must not close over module scope.

/** What stands for the name of a control without one: an icon button. In the order in which a person would be told: its own label,
 *  title, picture or description, then the label of what is wrapped around this one control alone. A wrapper that holds another control
 *  as well says nothing about either, and neither does anything beyond the cell or list item the control is in. */
export function controlHint(element,skip){
 const clean=text=>(text??"").replace(/\p{Co}/gu,"").replace(/\s+/gu," ").trim();
 const root=element.getRootNode?.();
 const said=attribute=>node=>clean((node.getAttribute(attribute)??"").split(/\s+/u).filter(Boolean).slice(0,8).map(id=>root?.getElementById?.(id))
  .filter(target=>target&&!target.closest(skip)&&!target.querySelector(skip)).map(target=>target.textContent).join(" "));
 const tip=node=>{
  for(const name of ["title","data-tooltip","data-original-title","data-bs-original-title","data-tip","tooltip","ng-reflect-message"]){
   const text=clean(node.getAttribute(name));
   if(text)return text;
  }
  return "";
 };
 const label=node=>said("aria-labelledby")(node)||clean(node.getAttribute("aria-label"));
 const own=[["label",()=>label(element)],["title",()=>tip(element)],
  ["icon",()=>clean(element.querySelector("svg > title")?.textContent)||clean(element.querySelector("svg[aria-label],i[aria-label],i[title],svg[title]")?.getAttribute("aria-label")??element.querySelector("i[title],svg[title]")?.getAttribute("title"))],
  ["alt",()=>clean(element.querySelector("img[alt]")?.getAttribute("alt"))],["description",()=>said("aria-describedby")(element)]];
 // A label that repeats what is kept secret in it, beside it or in its row says nothing that may be told.
 const beside=element.closest?.("tr,[role=row],.ag-row")??element.parentElement?.closest?.("li")??element.parentElement;
 const tells=(node,text)=>[...new Set([node,beside])].some(place=>repeats(text,protectedWords(place)));
 for(const [source,read] of own){const text=read();if(text&&!tells(element,text))return {text:text.slice(0,120),source};}
 const controls="a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=menuitem],[role=checkbox],[role=switch],[role=tab],[role=combobox],[onclick]";
 const edge="td,th,li,tr,table,form,main,nav,body,[role=cell],[role=gridcell],[role=row],[role=listitem],[role=toolbar],[role=dialog],.ag-cell,.ag-row";
 for(let node=element.parentElement,level=0;node&&level<5;node=node.parentElement,level++){
  if(node.matches(skip)||[...node.querySelectorAll(controls)].some(other=>other!==element&&!element.contains(other)))return null;
  const text=label(node)||tip(node)||said("aria-describedby")(node);
  if(text&&!tells(node,text))return {text:text.slice(0,120),source:"around"};
  if(node.matches(edge))return null;
 }
 return null;
}

/** The row a control is in, in the words that stand in it: enough to tell it from the other rows, and empty outside of one. */
export function rowWords(element){
 const row=element.closest("tr,[role=row],.ag-row");
 if(!row)return [];
 const cells=[...row.querySelectorAll("th,td,[role=cell],[role=gridcell],[role=rowheader],.ag-cell")];
 return (cells.length?cells:[row]).map(cell=>cell.textContent.replace(/\s+/gu," ").trim().slice(0,120)).filter(Boolean).slice(0,4);
}

/** The nearest thing around a row that scrolls up and down, the table's own viewport included. */
export function scrollPort(row){
 for(let node=row;node&&node!==document.body&&node!==document.documentElement;node=node.parentElement??node.getRootNode().host){
  if(node.scrollHeight>node.clientHeight+4&&/(auto|scroll)/u.test(getComputedStyle(node).overflowY))return node;
 }
 const root=document.scrollingElement??document.documentElement;
 return root.scrollHeight>root.clientHeight+4?root:null;
}

/** How a table that shows a part of its rows goes on: with a pager beside it, which says so in its own words. */
export function tablePager(table,skip){
 const flat=node=>(node.innerText??node.textContent??"").replace(/\s+/gu," ").trim();
 const digits="(\\d[\\d.,\\u00a0\\u202f']*)",count=text=>Number(text.replace(/[^\d]/gu,""));
 const forms=[[new RegExp(digits+"\\s*(?:-|\\u2013|\\u2014|~|to)\\s*"+digits+"\\s*(?:of|/|out of|von|sur|de|\\uC911|\\uAC1C \\uC911)\\s*(?:about |~)?"+digits,"iu"),[1,2,3]],
  [new RegExp("(?:total|\\uCD1D|\\uC804\\uCCB4)\\s*:?\\s*"+digits+"\\D{0,12}?"+digits+"\\s*(?:-|\\u2013|~)\\s*"+digits,"iu"),[2,3,1]]];
 const rangeOf=text=>{
  for(const [form,order] of forms){
   const found=form.exec(text);
   if(!found)continue;
   const [first,last,total]=order.map(at=>count(found[at]));
   if(first>=1&&last>=first&&total>=last&&Number.isSafeInteger(total))return {shown:[first,last],total};
  }
  return null;
 };
 const named=node=>[node.getAttribute("rel"),node.getAttribute("aria-label"),node.getAttribute("title"),node.getAttribute("ref"),node.getAttribute("data-ref"),flat(node),
  node.querySelector("[aria-label],[title]")?.getAttribute("aria-label"),node.parentElement?.childElementCount===1?node.parentElement.getAttribute("title")??node.parentElement.getAttribute("aria-label"):null,
  typeof node.className==="string"?node.className:""].filter(Boolean).join(" | ");
 const isNext=text=>/(?:^|[^a-z])next(?:[^a-z]|$)|btnext\b|\uB2E4\uC74C|suivant|weiter|siguiente|chevron[-_ ]?right|arrow[-_ ]?right|(?:^|\| )[>\u203A\u2192](?: \||$)/iu.test(text)&&!/(?:^|[^a-z])last(?:[^a-z]|$)|btlast\b/iu.test(text);
 const controls="button,a,[role=button],[role=link]",root=table.getRootNode?.();
 let looked=0;
 // A grid can carry its pager in itself: at its foot, or beside the part that holds its rows.
 const body="tbody,thead,[role=row],.ag-row",data="table,[role=grid],[role=table],.ag-root";
 const beside=node=>!node.contains(table)&&(!table.contains(node)||!node.closest(body)&&node.closest(data)===table);
 for(let around=table,inner=null,level=0;around&&level<8;inner=around,around=around.parentElement??around.getRootNode?.().host,level++){
  let best=null;
  // What stands in the table, in another one or in what was looked through before is no pager of this one, and costs nothing.
  const walker=document.createTreeWalker(around,NodeFilter.SHOW_ELEMENT,{acceptNode:node=>node===inner||node.matches(data)||around===table&&node.matches(body)?NodeFilter.FILTER_REJECT:
   node.matches(skip)?NodeFilter.FILTER_SKIP:NodeFilter.FILTER_ACCEPT});
  // A page can have more in it than there is time for. What is marked as a pager is found all the same.
  for(let node=walker.nextNode();node&&++looked<=6000;node=walker.nextNode()){
   if((node.textContent??"").length>240||!/\d/u.test(node.textContent??"")||!node.checkVisibility({visibilityProperty:true}))continue;
   const text=flat(node),range=text.length<=200?rangeOf(text):null;
   if(range&&(!best||best.node.contains(node)))best={node,...range};
  }
  const place=best?.node??[...around.querySelectorAll('.ag-paging-panel,.pagination,[aria-label*="pagination" i],[class*="paginator"]')]
   .find(node=>beside(node)&&node.checkVisibility({visibilityProperty:true}));
  if(!place)continue;
  let next=null;
  for(let box=place,up=0;box&&!box.contains(table)&&up<5&&!next;box=box.parentElement,up++)
   next=[...box.querySelectorAll(controls)].find(node=>isNext(named(node))&&node.checkVisibility({visibilityProperty:true}))??null;
  if(!best&&!next)continue;
  return {shown:best?.shown,total:best?.total,next,ended:!!next&&(next.matches(":disabled")||next.closest('[aria-disabled="true"],.disabled')!==null)};
 }
 return null;
}
