// Scrolling as an action with a result: what was moved, from where to where, and whether there is more. The functions run in the page and
// must not close over module scope.
import {withHelpers} from "./page_secrets.mjs";

/** Scrolls one container and answers what became of it. `element` is a container or anything in it; without one the document is meant if
 *  it scrolls, else the largest scrolling part of the screen. */
export async function scrollInPage(element,{x=0,y=0,to=null,skip}){
 const page=document.scrollingElement??document.documentElement;
 const sideways=x!==0;
 const room=node=>sideways?node.scrollWidth-node.clientWidth:node.scrollHeight-node.clientHeight;
 const free=node=>/(auto|scroll)/u.test(getComputedStyle(node)[sideways?"overflowX":"overflowY"]);
 const held=()=>[document.documentElement,document.body].some(node=>node&&/(hidden|clip)/u.test(getComputedStyle(node)[sideways?"overflowX":"overflowY"]));
 const scrolls=node=>room(node)>1&&(node===page?!held():free(node));
 let target=null;
 if(element){
  for(let node=element;node&&!target;node=node.assignedSlot??node.parentElement??node.getRootNode().host??null)
   if(node===page||node===document.body?scrolls(page):scrolls(node))target=node===document.body?page:node;
 }else if(scrolls(page))target=page;
 else{
  let most=0,looked=0;
  const roots=[document];
  for(let i=0;i<roots.length;i++)for(const node of roots[i].querySelectorAll("*")){
   if(node.shadowRoot)roots.push(node.shadowRoot);
   if(++looked>20000)break;
   if(!(room(node)>4)||!scrolls(node)||node.closest(skip)||!node.checkVisibility({visibilityProperty:true}))continue;
   const box=node.getBoundingClientRect();
   const area=Math.max(0,Math.min(box.right,innerWidth)-Math.max(box.left,0))*Math.max(0,Math.min(box.bottom,innerHeight)-Math.max(box.top,0));
   if(area>most){most=area;target=node;}
  }
 }
 if(!target){
  const reason=room(page)>1&&held()?"page_held":element||sideways?"not_scrollable":"everything_is_in_view";
  return {moved:false,reason,canvas:!!document.querySelector("canvas"),...(reason==="everything_is_in_view"?{at_start:true,at_end:true}:{})};
 }
 const at=()=>({x:Math.round(target.scrollLeft),y:Math.round(target.scrollTop)});
 const before=at();
 if(to==="start"||to==="end")target.scrollTo({...(sideways?{left:to==="start"?0:target.scrollWidth}:{top:to==="start"?0:target.scrollHeight}),behavior:"instant"});
 else target.scrollBy({left:x,top:y,behavior:"instant"});
 // The page draws what came into view, and may move it back. The place is read when it holds still.
 let last=at();
 for(let still=0,rounds=0;still<2&&rounds<12;rounds++){
  await new Promise(resolve=>{const timer=setTimeout(resolve,60);requestAnimationFrame(()=>requestAnimationFrame(()=>{clearTimeout(timer);resolve();}));});
  const now=at();
  still=now.x===last.x&&now.y===last.y?still+1:0;
  last=now;
 }
 const value=sideways?target.scrollLeft:target.scrollTop,most=room(target);
 const moved=last.x!==before.x||last.y!==before.y,at_start=value<=1,at_end=value>=most-1;
 return {container:target===page?{tag:"document"}:{tag:target.localName,...(target.getAttribute("role")?{role:target.getAttribute("role")}:{}),
   ...((target.getAttribute("aria-label")||target.id)?{label:(target.getAttribute("aria-label")||target.id).slice(0,80)}:{})},
  before,after:last,moved,at_start,at_end,scroll_height:target.scrollHeight,client_height:target.clientHeight,
  ...(moved?{}:{reason:at_end&&(to==="end"||(sideways?x:y)>0)?"at_end":at_start?"at_start":"held_by_the_page"})};
}

/** How much larger or smaller the page shows an element from top to bottom than it lays it out: 1, unless something around it is transformed
 *  or zoomed. */
export function shownAt(port){
 const changes=node=>{
  const {transform,scale,zoom}=getComputedStyle(node);
  return transform!=="none"||!!scale&&scale!=="none"||!!zoom&&zoom!=="normal"&&Number(zoom)!==1;
 };
 let at=port;
 while(at&&!changes(at))at=at.parentElement;
 if(!at)return 1;
 // Measured on the tallest thing in it: what is laid out is told in whole pixels.
 let tallest=port;
 for(let node=port,level=0;node&&level<8;level++){
  node=[...node.children].slice(0,50).filter(child=>!changes(child)).reduce((most,child)=>(child.offsetHeight||0)>(most?.offsetHeight||0)?child:most,null);
  if((node?.offsetHeight||0)>tallest.offsetHeight)tallest=node;
 }
 return tallest.offsetHeight>0?tallest.getBoundingClientRect().height/tallest.offsetHeight||1:1;
}

/** One step down in a table that draws its rows while it is scrolled, with an overlap that shows that no row was passed over. */
async function stepPortInPage(port,{start=false}={}){
 const before=port.scrollTop,rows=()=>port.querySelectorAll("tr,[role=row],.ag-row"),mark=()=>{const all=rows();return all.length+"|"+(all[0]?.textContent??"")+"|"+(all[all.length-1]?.textContent??"");};
 const drawn=mark(),height=port.scrollHeight;
 // How far the rows that are drawn go on without a hole below what is in view, in the units the table scrolls in. A row without words
 // is the place of rows that are not drawn.
 const whole=port===document.scrollingElement||port===document.documentElement,scale=shownAt(port);
 const ahead=()=>{
  const edge=whole?port.clientHeight:port.getBoundingClientRect().bottom;let reach=edge-4;
  for(const box of [...rows()].filter(row=>row.textContent.trim()).map(row=>row.getBoundingClientRect()).sort((a,b)=>a.top-b.top))
   if(box.top<=reach+4&&box.bottom>reach)reach=box.bottom;
  return reach>edge-4?(reach-edge)/scale:-Infinity;
 };
 if(start)port.scrollTo({top:0,behavior:"instant"});
 else port.scrollBy({top:Math.max(20,Math.floor(port.clientHeight*0.7),Math.floor(Math.min(ahead(),port.scrollHeight))),behavior:"instant"});
 const until=performance.now()+900,waits=()=>Boolean(port.querySelector('[aria-busy="true"]')||port.getAttribute("aria-busy")==="true");
 for(let still=0,last=null;performance.now()<until;){
  await new Promise(resolve=>{const timer=setTimeout(resolve,60);requestAnimationFrame(()=>requestAnimationFrame(()=>{clearTimeout(timer);resolve();}));});
  const now=mark()+"|"+Math.round(port.scrollTop)+"|"+port.scrollHeight;
  still=now===last?still+1:0;last=now;
  // Rows that were drawn anew and hold still are the next ones. At the end of the way the page may still be fetching more.
  if(still>=2&&!waits()&&(mark()!==drawn||performance.now()>until-300))break;
 }
 return {before:Math.round(before),after:Math.round(port.scrollTop),at_end:port.scrollTop>=port.scrollHeight-port.clientHeight-1,grew:port.scrollHeight>height,pending:waits(),filled:ahead()>=-4,scale,connected:port.isConnected};
}
export const stepPort=withHelpers(stepPortInPage,shownAt);
/** Looks at the end of something that scrolls: `came` says that rows came there, `pending` that the page says it is fetching. It stays there, so
 *  that what the page asks for can be waited for; putBack puts it back. */
export async function goToEnd(port,{again=null}={}){
 const mark=()=>port.scrollHeight+"|"+port.querySelectorAll("tr,[role=row],.ag-row").length,waits=()=>Boolean(port.closest('[aria-busy="true"]')||port.querySelector('[aria-busy="true"]'));
 const top=port.scrollTop,was=again??mark();
 port.scrollTo({top:port.scrollHeight,behavior:"instant"});
 // A page often waits for a moment of rest before it asks for more.
 const begun=performance.now(),until=begun+1100,rest=begun+750;
 for(let still=0,last=null;performance.now()<until&&(still<4||performance.now()<rest)&&mark()===was;){
  await new Promise(resolve=>{const timer=setTimeout(resolve,60);requestAnimationFrame(()=>requestAnimationFrame(()=>{clearTimeout(timer);setTimeout(resolve,20);}));});
  const now=mark();
  still=now===last&&!waits()?still+1:0;last=now;
 }
 return {top,left:port.scrollTop,was,came:mark()!==was,pending:waits(),connected:port.isConnected};
}
export const scrollState=withHelpers(port=>({top:port.scrollTop,scale:shownAt(port),connected:port.isConnected}),shownAt);
export const putBack=(port,{top,left})=>{if(port.isConnected&&(left===undefined||Math.abs(port.scrollTop-left)<=2))port.scrollTo({top,behavior:"instant"});};
