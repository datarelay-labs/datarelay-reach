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
