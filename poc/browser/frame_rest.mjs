import {readFileSync} from "node:fs";

// A headless browser draws sixty frames a second for as long as anything on the page moves, although nobody sees them: an open
// dashboard with a moving map kept about one processor busy for the whole time its session was idle. A browser window that is
// covered or minimised does not draw either, but a headless one has no such state (`Browser.setWindowBounds`, the page's
// lifecycle state and `prefers-reduced-motion` change nothing in it).
//
// Frames are produced by one process of the browser, its GPU process, whether they come from CSS, SVG, a canvas or
// `requestAnimationFrame`. While nobody uses the browser that process is paused. Timers, requests, sockets and storage belong to
// other processes and go on, so the application keeps itself signed in and up to date. Everything that uses the page lets the
// frames go on first; the browser's clock did not stop, so what would have finished meanwhile is finished. What a page draws in
// its frames (a list it fills in an animation frame, what comes into view) waited, so a use begins after two of them.
//
// A page can also wait for that process in the middle of its own code (WebGL: reading pixels back, a new context). Its timers
// would stand still too, so pages are asked for a sign of life at rest. If one gives none, the frames go on. A page on a busy
// machine can be late as well, so only the second time in a row the browser stays awake for some minutes.
//
// The service reads something of its own from every browser once a minute (the sign-in it keeps for the person). Such a read asks
// the page and the browser, not the process that draws, so it is made at rest, and wakes the browser only when it gets no answer.
const REST_AFTER_MS=3000,PATIENCE_MS=750,RECHECK_MS=1000,LONGEST_WAIT_MS=15000,LONG_REQUEST_MS=10000,ALIVE_EVERY_MS=5000,ALIVE_WITHIN_MS=1500,DRAWN_WITHIN_MS=1000,AWAKE_FOR_MS=10*60*1000;

export function createFrameRest({context,mayRest=()=>true,restAfterMs=REST_AFTER_MS,recheckMs=RECHECK_MS,
 longestWaitMs=LONGEST_WAIT_MS,patienceMs=PATIENCE_MS,aliveEveryMs=ALIVE_EVERY_MS,aliveWithinMs=ALIVE_WITHIN_MS,awakeForMs=AWAKE_FOR_MS,signal=(pid,name)=>process.kill(pid,name),commandLine=pid=>readFileSync("/proc/"+pid+"/cmdline","utf8"),
 now=()=>performance.now(),onChange=()=>{}}){
 let holds=0,lastUse=now(),lastTraffic=lastUse,timer=null,paused=null,closed=false,session=null,changes=0,notBefore=0,late=0,watch=null;
 const requests=new Map();
 // In the order they began, so the ones that are open too long to wait for are the first ones.
 function forgetLong(at){for(const [request,since] of requests){if(at-since<LONG_REQUEST_MS)break;requests.delete(request);}}
 const started=request=>{lastTraffic=now();forgetLong(lastTraffic);requests.set(request,lastTraffic);};
 const ended=request=>{if(requests.delete(request))lastTraffic=now();};
 context.on?.("request",started);
 context.on?.("requestfinished",ended);
 context.on?.("requestfailed",ended);
 function resume(){
  changes++;
  clearTimeout(watch);
  if(paused===null)return;
  const pid=paused;
  paused=null;
  // The process may have ended meanwhile; there is nothing to let go on then.
  try{signal(pid,"SIGCONT");}catch{}
  onChange("resumed");
 }
 // A page that is still fetching what it shows is left to finish drawing it, but not for ever: a request that stays open is how
 // many applications wait for news.
 function settled(){
  const at=now();
  if(at-lastUse>=longestWaitMs)return true;
  if(at-lastTraffic<recheckMs)return false;
  forgetLong(at);
  return requests.size===0;
 }
 function schedule(soonest=recheckMs){
  clearTimeout(timer);
  timer=null;
  if(closed||holds>0||paused!==null)return;
  timer=setTimeout(()=>void rest(),Math.max(soonest,restAfterMs-(now()-lastUse),notBefore-now()));
  timer.unref?.();
 }
 async function rest(){
  timer=null;
  if(closed||holds>0||paused!==null)return;
  if(!mayRest()||!settled())return schedule();
  const turn=changes;
  let pid;
  try{
   session??=await context.browser().newBrowserCDPSession();
   const {processInfo}=await session.send("SystemInfo.getProcessInfo");
   pid=processInfo.find(({type})=>type==="GPU")?.id;
  }catch{session=null;return schedule();}
  // Anything that used the browser meanwhile comes first, and only the process that was named is ever paused.
  if(closed||holds>0||turn!==changes||!mayRest())return schedule();
  try{
   if(!Number.isSafeInteger(pid)||pid<2||!commandLine(pid).split(/[\0 ]/u).includes("--type=gpu-process"))return schedule();
   signal(pid,"SIGSTOP");
  }catch{return schedule();}
  paused=pid;
  onChange("paused");
  watchPages(aliveWithinMs);
 }
 // Any page of the browser may be the one that waits: they are asked together, and a page that is gone or refuses has answered.
 function watchPages(after){
  const turn=changes;
  watch=setTimeout(async()=>{
   let limit;
   const answered=await Promise.race([Promise.all(context.pages().map(page=>page.evaluate("1").catch(()=>{}))).then(()=>true),
    new Promise(resolve=>{limit=setTimeout(resolve,aliveWithinMs,false);})]);
   clearTimeout(limit);
   if(turn!==changes)return;
   if(answered){late=0;return watchPages(aliveEveryMs);}
   if(++late===2){late=0;notBefore=now()+awakeForMs;}
   resume();
   schedule();
  },after);
  watch.unref?.();
 }
 // Somebody uses the browser until the returned function is called. `use:false` is for the service's own reads: the time without
 // use goes on, and a browser that was resting rests again at once, because nothing on its page changed.
 function hold({use=true}={}){
  const rested=paused!==null;
  let held=true;
  holds++;
  clearTimeout(timer);
  timer=null;
  if(use)lastUse=now();
  resume();
  return ()=>{
   if(!held)return;
   held=false;
   holds--;
   if(use)lastUse=now();
   schedule(!use&&rested?0:recheckMs);
  };
 }
 return Object.freeze({
  hold,
  // One of the service's own reads. At rest it is made as it is; without an answer in time the browser is woken for it.
  async quietly(read){
   let release=paused===null?hold({use:false}):null;
   const patience=release?null:setTimeout(()=>{release=hold({use:false});},patienceMs);
   try{return await read();}finally{clearTimeout(patience);release?.();}
  },
  // The person got the browser, or it is about to close: frames go on, and rest is considered again only when it is allowed.
  wake(){lastUse=now();resume();schedule();},
  resting:()=>paused!==null,
  // Two frames of every page, so that what waited for a frame is on it. Bounded: a page may have no time for one.
  async drawn(){
   let limit;
   const two=()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve())));
   await Promise.race([Promise.all(context.pages().map(page=>page.evaluate(two).catch(()=>{}))),
    new Promise(resolve=>{limit=setTimeout(resolve,DRAWN_WITHIN_MS);})]);
   clearTimeout(limit);
  },
  start:schedule,
  close(){
   closed=true;
   clearTimeout(timer);
   context.off?.("request",started);
   context.off?.("requestfinished",ended);
   context.off?.("requestfailed",ended);
   resume();
  }
 });
}
