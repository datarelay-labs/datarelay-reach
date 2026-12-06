import {isolationUnavailable} from "./playwright_protected_view.mjs";

// Browser screenshots use native device pixels. The CSS rectangle is bounded
// before Chromium allocates a bitmap. An element is resolved by the scoped
// browser navigator before it reaches the capture path.
const resolutions=Object.freeze({
 fhd:{width:1920,height:1080},qhd:{width:2560,height:1440},uhd:{width:3840,height:2160}
});
const kinds=new Set(["viewport","element","region","full_page","tile"]);
const fields=["x","y","width","height"];
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
 Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const position=value=>Number.isSafeInteger(value)&&value>=0&&value<=2147483647;

export function validCapture(input){
 const kind=input?.kind,hasResolution=!!input&&Object.hasOwn(input,"resolution");
 const rectangle=kind==="region"||kind==="tile";
 const elementFields=Object.hasOwn(input??{},"control")?["control"]:["revision","ref"];
 if(!kinds.has(kind)||!exact(input,["kind",...(kind==="element"?elementFields:[]),
    ...(rectangle?["rect"]:[]),...(hasResolution?["resolution"]:[])]))return false;
 if(hasResolution&&(kind!=="viewport"||typeof input.resolution!=="string"||!Object.hasOwn(resolutions,input.resolution)))return false;
 if(!rectangle)return true;
 const rect=input.rect;
 return exact(rect,fields)&&fields.every(key=>position(rect[key]))&&rect.width>0&&rect.height>0;
}

function layout(){
 const root=document.documentElement,body=document.body;
 return {
   x:window.scrollX,y:window.scrollY,
   width:Math.max(root.scrollWidth,root.offsetWidth,root.clientWidth,body?.scrollWidth??0,body?.offsetWidth??0),
   height:Math.max(root.scrollHeight,root.offsetHeight,root.clientHeight,body?.scrollHeight??0,body?.offsetHeight??0)
 };
}

function paintAfterResize(){
 return new Promise(resolve=>{
   const timer=setTimeout(()=>resolve(false),500);
   requestAnimationFrame(()=>requestAnimationFrame(()=>{
     clearTimeout(timer);
     resolve(true);
   }));
 });
}

const inside=(rect,bounds)=>rect.x+rect.width<=bounds.width&&rect.y+rect.height<=bounds.height;
const fits=(size,dpr)=>size&&size.width>=1&&size.height>=1&&Math.ceil(size.width*dpr)<=3840&&
 Math.ceil(size.height*dpr)<=3840&&Math.ceil(size.width*dpr)*Math.ceil(size.height*dpr)<=3840*2160;

export async function renderOriginalPng(page,input,{locator,element,mask,dpr,stillCurrent,timeout}){
 if(!mask?.length)return isolationUnavailable();
 const viewport=page.viewportSize(),resolution=resolutions[input.resolution];
 if(!viewport)return {status:"CAPTURE_LIMIT"};
 const resized=resolution?{width:resolution.width/dpr,height:resolution.height/dpr}:null;
 const changesViewport=!!resized&&(viewport.width!==resized.width||viewport.height!==resized.height);
 const fullPage=input.kind==="full_page"||input.kind==="tile";
 const options={type:"png",scale:"device",animations:"disabled",timeout,mask};
 const target=element??locator;
 const restoreScroll=changesViewport||!!target;
 const state=(fullPage||restoreScroll)?await page.evaluate(layout):null;
 if(!await stillCurrent())return {status:"FORBIDDEN"};
 try{
   if(changesViewport){
     await page.setViewportSize(resized);
     if(!await stillCurrent())return {status:"FORBIDDEN"};
     if(!await page.evaluate(paintAfterResize))return {status:"BROWSER_UNAVAILABLE"};
   }
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   if(target){
     if(locator&&await locator.count()!==1)return {status:"CONTROL_NOT_OBSERVED"};
     const bounds=await target.boundingBox({timeout});
     if(!fits(bounds,dpr)||bounds.width>viewport.width||bounds.height>viewport.height)return {status:"CAPTURE_LIMIT"};
     return {status:"OK",bytes:await target.screenshot(options)};
   }
   const bounds=fullPage?state:resized??viewport;
   const clip=input.rect??(fullPage?{x:0,y:0,width:bounds.width,height:bounds.height}:null);
   if(!fits(clip??bounds,dpr)||(clip&&!inside(clip,bounds)))return {status:"CAPTURE_LIMIT"};
   return {status:"OK",bytes:await page.screenshot({...options,...(clip?{clip}:{}),...(fullPage?{fullPage:true}:{})}),
     expected:clip??bounds,dpr};
 }finally{
   if(changesViewport)await page.setViewportSize(viewport);
   if(restoreScroll&&await stillCurrent())
     await page.evaluate(({x,y})=>window.scrollTo({left:x,top:y,behavior:"instant"}),{x:state.x,y:state.y});
 }
}
