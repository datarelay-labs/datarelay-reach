// The picture of a browser while the AI works in it, for the person whose browser it is. It only looks: there is no way to send
// anything to the page, and a slow viewer gets fewer pictures instead of holding the page up. The one thing the person's window
// decides is the size of the page, the same for both, and only between two requests of the AI (`resize`).
//
// It answers like the driver of a person who has control (viewer_driver.mjs), so that one viewer shows both.
import {randomUUID} from "node:crypto";
import {nearly,sharedViewport} from "./shared_viewport.mjs";

const everyMs=200,quietMs=1000,openMs=3000,quality=60,widest={maxWidth:2560,maxHeight:1440};
const within=(promise,ms)=>{
 let timer;
 return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("timeout")),ms);})]).finally(()=>clearTimeout(timer));
};

// `pages()` are the tabs there are ({id,page,origin}), `shown()` the page the AI acted on last, `subscribe` tells of tabs that come
// and go, `hold()` keeps the browser drawing until what it answers is called, and `resize(page,size)` gives a page another size when no request
// of the AI runs; it answers false when it did not. The returned driver is told by `acted()` that
// something is done on the page, and by `moved()` that the AI turned to another one.
export function createWatchDriver({pages,shown,subscribe,hold=null,resize=null,onEnded=null}){
 const ended=new AbortController();
 let stream=null;
 const current=()=>{
  const list=pages(),wanted=shown();
  return list.find(entry=>entry.page===wanted)??list[0]??null;
 };
 const end=async()=>{
  if(ended.signal.aborted)return true;
  ended.abort();
  untrack?.();
  await stream?.stop();
  try{onEnded?.();}catch{}
  return true;
 };
 const moved=()=>{void stream?.follow();};
 const untrack=subscribe?.(moved);

 function openStream({onFrame,onStopped}){
  if(ended.signal.aborted)return {status:404};
  if(stream)return {status:409};
  const first=current();
  if(!first)return {status:409};
  const release=hold?.();
  let retry,delay=everyMs;
  let closed=false,cast=null,turn=Promise.resolve();
  // One picture is asked for at a time. The browser's own stream would copy every one of the sixty frames a second of a page that
  // moves, seen or not (0.9 of a processor more, against 0.2 this way), so it is opened for one picture and closed again. The next
  // one is asked for when the last one is with the person, a moment later, and less often while the page stands still: a slow
  // viewer slows the pictures down and nothing else, and however a page ends up, that is what the last picture shows.
  let sent=0,written=0,last=null,gap=everyMs,timer=null;
  const plan=wait=>{clearTimeout(timer);timer=closed?null:setTimeout(ask,wait);};
  const ask=()=>{
   timer=null;
   const mine=cast;
   if(closed||!mine||mine.asked)return;
   if(written<sent){mine.due=true;return;}
   mine.asked=true;
   const given=()=>{mine.asked=false;clearTimeout(mine.late);void mine.session.send("Page.stopScreencast").catch(()=>{});};
   mine.late=setTimeout(()=>{given();if(cast===mine)plan(gap);},openMs);
   mine.answer=({data,metadata})=>{
    if(!mine.asked)return;
    given();
    if(closed||cast!==mine)return;
    const same=data===last;
    gap=same?Math.min(gap*2,quietMs):everyMs;
    const width=Math.round(metadata.deviceWidth),height=Math.round(metadata.deviceHeight);
    if(!same&&width>0&&height>0&&width<=65535&&height<=65535){last=data;sent++;onFrame({data:Buffer.from(data,"base64"),width,height});}
    plan(gap);
   };
   mine.session.send("Page.startScreencast",{format:"jpeg",quality,...widest,everyNthFrame:1}).catch(()=>{given();if(cast===mine)plan(quietMs);});
  };
  const drop=async()=>{
   const old=cast;cast=null;
   if(!old)return;
   clearTimeout(old.late);
   await within(old.session.send("Page.stopScreencast"),openMs).catch(()=>{});
   await old.session.detach().catch(()=>{});
  };
  const follow=()=>turn=turn.then(async()=>{
   if(closed)return;
   clearTimeout(retry);
   const wanted=current();
   if(!wanted){void stop();return;}
   if(cast?.page===wanted.page)return;
   await drop();
   let opening;
   try{
    opening=wanted.page.context().newCDPSession(wanted.page);
    const session=await within(opening,openMs);
    opening=null;
    delay=everyMs;
    if(closed){await session.detach().catch(()=>{});return;}
    const mine=cast={page:wanted.page,session,asked:false,due:false,late:null,answer:null};
    session.on("Page.screencastFrame",frame=>mine.answer?.(frame));
    last=null;gap=everyMs;
    plan(0);
   }catch{
    // Timing out does not cancel creation. Nobody else will own a late session.
    if(opening)void opening.then(session=>session.detach()).catch(()=>{});
    await drop();
    if(closed)return;
    if(!pages().length){void stop();return;}
    retry=setTimeout(follow,delay);
    delay=Math.min(delay*2,openMs);
   }
  });
  const stop=async()=>{
   if(closed)return;
   closed=true;stream=null;clearTimeout(retry);
   clearTimeout(timer);
   release?.();
   try{onStopped?.();}catch{}
   await turn.catch(()=>{});
   await drop();
  };
  const soon=()=>{if(gap>everyMs){gap=everyMs;if(timer)plan(everyMs);}};
  stream={stop,follow,soon,wrote:count=>{written=Math.max(written,count);if(cast?.due){cast.due=false;plan(0);}}};
  void follow();
  return {status:200,streamId:randomUUID(),stream,tabId:first.id,tabOrigin:first.origin??""};
 }
 const refused=()=>409;
 return Object.freeze({
  live:()=>!ended.signal.aborted,signal:ended.signal,hasTabs:()=>true,moved,acted:()=>stream?.soon(),openStream,end,
  tabs:()=>({selected:current()?.id??null,tabs:pages().map(({id,origin})=>({id,origin:origin??null}))}),
  loadIssue:()=>null,readiness:async()=>true,paint:()=>204,streamFailed:()=>false,
  // Nothing of a person reaches the page from here, whoever asks.
  async viewport(input){
   if(ended.signal.aborted)return 404;
   if(!resize)return 409;
   if(!input||Object.keys(input).length!==2||!["width","height"].every(side=>Number.isSafeInteger(input[side])&&input[side]>0))return 422;
   const page=current()?.page;
   if(!page)return 409;
   const target=sharedViewport(input);
   if(nearly(page.viewportSize?.(),target))return 204;
   try{
    if(!await resize(page,target,ended.signal))return 409;
    stream?.soon();
    return 204;
   }catch{return 502;}
  },
  input:async()=>({status:409}),switchTab:refused,giveBack:refused,cancel:refused
 });
}
