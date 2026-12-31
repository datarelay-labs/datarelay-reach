// One size of the page for the person and for the AI. The person's window decides it, for control and for looking on, and the change of
// control changes nothing: what one sees is what the other works on. Never smaller than what a page for a computer is laid out for,
// never beyond QHD, and in the window's own proportions as far as these bounds let it.
export const viewportMin={width:1024,height:576},viewportMax={width:2560,height:1440};
// The engine encodes frames in even pixels; an even viewport keeps every frame exactly as large as the viewport.
const between=(value,low,high)=>{const bounded=Math.min(high,Math.max(low,Math.round(value)));return bounded-bounded%2;};
export function sharedViewport({width,height}){
 const larger=Math.max(1,viewportMin.width/width,viewportMin.height/height),smaller=Math.min(1,viewportMax.width/width,viewportMax.height/height);
 const scale=larger>1?larger:smaller;
 return {width:between(width*scale,viewportMin.width,viewportMax.width),height:between(height*scale,viewportMin.height,viewportMax.height)};
}
/** Two sizes so near to each other that nobody sees the difference: the page is not laid out anew for it. */
export const nearly=(left,right)=>!!left&&!!right&&["width","height"].every(side=>Math.abs(left[side]-right[side])<=right[side]*0.02);

/** Gives a page the size of the window that asked last. `busy` says whether a request of the AI runs: it is waited for. An older wish that
 *  still waits is given up, and one that is under way is let to its end first, so that the size that stays is the last one's. */
export function createResizer(busy,{waitMs=20000,pauseMs=50}={}){
 let running=null,latest=0;
 return Object.freeze({
  running:()=>running,
  async resize(page,size,signal){
   const turn=++latest,until=performance.now()+waitMs,given=()=>turn!==latest||signal.aborted||page.isClosed();
   for(;;){
    if(given())return false;
    if(!running&&nearly(page.viewportSize?.(),size))return true;
    if(!running&&!busy())break;
    if(performance.now()>until)return false;
    await new Promise(resolve=>setTimeout(resolve,pauseMs));
   }
   const mine=running=(async()=>{await page.setViewportSize(size);return true;})();
   try{return await mine;}finally{running=null;}
  }
 });
}
