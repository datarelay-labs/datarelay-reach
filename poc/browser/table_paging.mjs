// How a table that shows a part of its rows goes on: with a pager or a control that brings more, in the table itself or right beside it. The
// function is written into the page with whatever calls it and must not close over module scope.

/** What leads on from the rows of a table, or null where nothing does. `kind` is `pager` (`shown` and `total` where the page tells them,
 *  `at_least` where it says only that there are so many or more, as "20+" does, the control that leads on as `next`, `ended` on the last
 *  page), `more` (a control that brings more rows), or `unclear`: something there may lead on, and what it is cannot be told. Whatever is
 *  found here keeps the table from being called complete (table_extent.mjs). */
export function tablePaging(table,skip){
 const flat=node=>(node.innerText??node.textContent??"").replace(/\s+/gu," ").trim();
 const digits="(\\d[\\d.,\\u00a0\\u202f']*)",count=text=>Number(text.replace(/[^\d]/gu,""));
 const forms=[[new RegExp(digits+"\\s*(?:-|\\u2013|\\u2014|~|to)\\s*"+digits+"\\s*(?:of|/|out of|von|sur|de|\\uC911|\\uAC1C \\uC911)\\s*(?:about |~)?"+digits,"diu"),[1,2,3]],
  [new RegExp("(?:total|\\uCD1D|\\uC804\\uCCB4)\\s*:?\\s*"+digits+"\\D{0,12}?"+digits+"\\s*(?:-|\\u2013|~)\\s*"+digits,"diu"),[2,3,1]]];
 const rangeOf=text=>{
  for(const [form,order] of forms){
   const found=form.exec(text);
   if(!found)continue;
   const [first,last,told]=order.map(at=>count(found[at])),after=text.slice(found.indices[order[2]][1]);
   // "2K" is a rounded number, and "20+" or "1K+" one that there may be more than.
   const rounded=/^\s?(?:[km](?!\p{L})|\uCC9C|\uB9CC)/iu.test(after),open=rounded||/^(?:\+(?!\d)|\s?(?:\uAC1C|\uAC74)?\s?\uC774\uC0C1|\s?or more\b)/iu.test(after),total=rounded?last:told;
   if(first>=1&&last>=first&&total>=last&&Number.isSafeInteger(total))return {shown:[first,last],total,...(open?{at_least:true}:{})};
  }
  return null;
 };
 const named=node=>[node.getAttribute("rel"),node.getAttribute("aria-label"),node.getAttribute("title"),node.getAttribute("ref"),node.getAttribute("data-ref"),flat(node),
  node.querySelector("[aria-label],[title]")?.getAttribute("aria-label"),node.parentElement?.childElementCount===1?node.parentElement.getAttribute("title")??node.parentElement.getAttribute("aria-label"):null,
  typeof node.className==="string"?node.className:""].filter(Boolean).join(" | ");
 const visible=node=>node.checkVisibility({visibilityProperty:true});
 const isLast=text=>/(?:^|[^a-z])last(?:[^a-z]|$)|btlast\b/iu.test(text);
 // "Next month" turns a calendar and "next slide" a show.
 const other=text=>/\b(?:month|year|day|week|hour|slide|image|photo|step|tab|track|video|event|alert|case|article)\b/iu.test(text);
 const isNext=text=>/(?:^|[^a-z])next(?:[^a-z]|$)|btnext\b|\uB2E4\uC74C|suivant|weiter|siguiente|chevron[-_ ]?right|arrow[-_ ]?right|(?:^|\| )[>\u203A\u2192\u00BB](?: \||$)/iu.test(text)&&!isLast(text)&&!other(text);
 const isPrevious=text=>/(?:^|[^a-z])prev(?:ious)?(?:[^a-z]|$)|btprevious\b|\uC774\uC804|pr\u00E9c\u00E9dent|zur\u00FCck|anterior|chevron[-_ ]?left|arrow[-_ ]?left|(?:^|\| )[<\u2039\u2190\u00AB](?: \||$)/iu.test(text)&&!other(text);
 const isMore=text=>/(?:^|\| )(?:load|show|view|see|fetch|get)\s+(?:\d+\s+)?(?:more|all|older|the rest)\b|(?:^|\| )(?:more|all|older)\s+(?:results|rows|records|items|entries|events|alerts)\b|\uB354\s?(?:\uBCF4\uAE30|\uBD88\uB7EC\uC624\uAE30|\uAC00\uC838\uC624\uAE30)|(?:\uBAA8\uB450|\uC804\uCCB4)\s?\uBCF4\uAE30/iu.test(text);
 const off=node=>!!node&&(node.matches(":disabled")||node.closest('[aria-disabled="true"],.disabled')!==null);
 const data="table,[role=grid],[role=treegrid],[role=table],.ag-root",controls="button,a,[role=button],[role=link],input[type=button],input[type=submit]";
 const marked='.ag-paging-panel,.pagination,[aria-label*="pagination" i],[class*="paginator" i],[class*="pagination" i],[class*="pager" i]';
 // A panel of its own beside the table, or the menu of the page: "View all" there is about something else. One that holds nothing but the
 // control goes with the table, and so does a heading above a table that has none of its own.
 const headings="h1,h2,h3,h4,h5,h6,[role=heading]",lists="ul,ol,dl,[role=list],[role=feed]",menus="nav,[role=navigation],[role=menu],[role=menubar]";
 const elsewhere=(node,around,inner)=>{
  if(node.closest(marked))return false;
  for(let at=node.parentElement;at&&at!==around&&!at.contains(table);at=at.parentElement){
   if(at.matches(menus)&&at.querySelectorAll(controls+",[role=menuitem]").length>1&&(before(at,table)||at.querySelector(lists)))return true;
   if(at.querySelector(lists)&&(at.matches("aside,[role=complementary]")||at.querySelector(headings)&&(before(table,at)||inner?.querySelector(headings+",caption"))))return true;
  }
  return false;
 };
 // Beside a single number that can be pressed stands the one of the page that is shown: "1 [2]".
 const besideNumber=node=>{
  for(let at=node.parentElement,up=0;at&&up<3&&!at.contains(table);at=at.parentElement,up++){
   const words=[...at.querySelectorAll("*")].filter(each=>!each.childElementCount).map(flat).concat([...at.childNodes].filter(each=>each.nodeType===Node.TEXT_NODE).map(each=>each.nodeValue.trim())).filter(Boolean);
   if(words.length>12||words.some(word=>!/^(?:\d{1,5}|[^\p{L}\p{N}]{1,3})$/u.test(word)))return false;
   const own=Number(flat(node));
   if(words.some(word=>/^\d+$/u.test(word)&&Math.abs(Number(word)-own)===1))return true;
  }
  return false;
 };
 // A table of a single line arranges the controls of a pager; one of several is another table, and what goes with it is not ours.
 const isData=node=>node.matches(data)&&node!==table&&node.querySelectorAll("tr,[role=row],.ag-row").length>1;
 // A record is a row of the table. The line at its foot and one whose single cell goes over several columns can hold the pager.
 const inRecord=node=>{
  for(let row=node.closest("tr,[role=row],.ag-row,thead");row&&table.contains(row);row=row.parentElement?.closest("tr,[role=row],.ag-row,thead")){
   if(row.closest(data)!==table)continue;
   return row.localName==="thead"||!row.closest("tfoot")&&!(row.cells?.length===1&&row.cells[0].colSpan>1);
  }
  return false;
 };
 const before=(left,right)=>Boolean(left.compareDocumentPosition(right)&Node.DOCUMENT_POSITION_FOLLOWING);
 let letters=0,looked=0,told=null;
 const answer=next=>({kind:"pager",shown:told.shown,total:told.total,...(told.at_least?{at_least:true}:{}),next,ended:off(next)});
 const root=table.getRootNode?.();
 for(let around=table,inner=null,level=0;around&&level<12&&around!==document.documentElement;inner=around,around=around.parentElement??around.getRootNode?.().host,level++){
  const inside=around===table,others=[...around.querySelectorAll(data)].filter(node=>(inside||!table.contains(node)&&!node.contains(table))&&isData(node));
  const ours=node=>{
   if(inner?.contains(node)||inside&&inRecord(node))return false;
   for(let at=node;at&&at!==around;at=at.parentElement)if(others.some(peer=>at.contains(peer)))return false;
   return inside||!others.some(peer=>before(table,node)?before(table,peer)&&before(peer,node):before(node,peer)&&before(peer,table));
  };
  // The words of a pager: "1 - 25 of 100", in one element or in several beside each other.
  let words=null;
  const tried=new Set(),texts=document.createTreeWalker(around,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT,{acceptNode:node=>node.nodeType===Node.TEXT_NODE?/\d/u.test(node.nodeValue)?NodeFilter.FILTER_ACCEPT:NodeFilter.FILTER_REJECT:
   node===inner||isData(node)||inside&&node.matches("tr,[role=row],.ag-row,thead")&&inRecord(node)?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_SKIP});
  for(let text=texts.nextNode();text&&++letters<20_000;text=texts.nextNode())
   for(let node=text.parentElement,up=0;node&&node!==around&&up<4&&!tried.has(node);node=node.parentElement,up++){
    tried.add(node);
    if((node.textContent??"").length>240)break;
    const range=!node.closest(skip)&&visible(node)?rangeOf(flat(node)):null;
    if(range&&ours(node)){if(!words)words={node,...range};break;}
   }
  // What can be pressed there. Far from the table only what is marked as a pager is one.
  const near=level<6,places=[...around.querySelectorAll(marked)].filter(node=>!node.contains(table)&&visible(node)&&ours(node));
  const scope=node=>near||places.some(place=>place.contains(node))||!!words&&!!words.node.parentElement?.parentElement?.parentElement?.contains(node);
  const found=[...around.querySelectorAll(controls)].filter(node=>++looked<20_000&&scope(node)&&!inner?.contains(node)&&visible(node)&&ours(node))
   .map(node=>({node,name:named(node)+(typeof node.value==="string"&&node.localName==="input"?" | "+node.value:"")}));
  const next=found.find(({name})=>isNext(name))?.node??null,previous=found.find(({name})=>isPrevious(name))?.node??null,more=found.find(({node,name})=>isMore(name)&&!elsewhere(node,around,inner))?.node??null;
  // "1 2 3": the pages by their numbers. The one that is shown is often no control.
  const pages=found.filter(({node})=>/^\d{1,5}$/u.test(flat(node))).map(({node})=>({node,number:Number(flat(node))}));
  const numbered=pages.length>1||pages.length===1&&(places.length>0||inside||besideNumber(pages[0].node));
  const box=words?.node??places[0]??null;
  // One of several next controls: the one with the words or the mark.
  let ahead=null;
  for(let at=box,up=0;at&&!at.contains(table)&&up<5&&!ahead;at=at.parentElement,up++)ahead=found.find(({node,name})=>at.contains(node)&&isNext(name))?.node??null;
  ahead??=next;
  // The words can stand above the table and the controls below it, further out. What is only called next there has to look like a pager.
  if(told){if(ahead&&(places.length||previous||numbered))return answer(ahead);continue;}
  if(words){
   told=words;
   if(ahead||told.shown[0]===1&&told.shown[1]===told.total&&!told.at_least)return answer(ahead);
   continue;
  }
  if(ahead&&(places.length||previous||numbered||inside))return {kind:"pager",next:ahead,ended:off(ahead)};
  if(more&&!off(more))return {kind:"more",next:more,ended:false};
  if(numbered){
   const current=Number(flat(around.querySelector('[aria-current]:not([aria-current=false]),.active,.current,.selected')??table).match(/^\d{1,5}$/u)?.[0]??NaN);
   // On the last page none of the other numbers is higher.
   return current>Math.max(...pages.map(({number})=>number).filter(number=>number!==current))?{kind:"pager",next:null,ended:true}:{kind:"unclear",next:null,ended:false};
  }
  if(ahead||previous&&!off(previous)&&places.length)return {kind:"unclear",next:ahead,ended:off(ahead)};
 }
 return told&&answer(null);
}
