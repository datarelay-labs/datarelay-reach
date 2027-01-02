// controlHint calls repeats, masked, protectedWords and isSecretField (page_secrets.mjs): whatever carries it into the page
// carries them too.
// In-page helpers that say what a control is called when it has no name of its own, and what scrolls a row. They are written into the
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
