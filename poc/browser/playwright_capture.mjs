import {isolationUnavailable} from "./playwright_protected_view.mjs";
import {captureArtifactLimits} from "./session_artifacts.mjs";

// Browser screenshots use native device pixels. The CSS rectangle is bounded
// before Chromium allocates a bitmap. An element is resolved by the scoped
// browser navigator before it reaches the capture path.
export const resolutions=Object.freeze({
 fhd:{width:1920,height:1080},qhd:{width:2560,height:1440},uhd:{width:3840,height:2160}
});
const tileOverlap=64;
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

function paintAfterScroll(){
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

function tileOffsets(length,size,overlap,max){
 const offsets=[0];
 const step=size-(overlap<size?overlap:0);
 for(let edge=size;edge<length;){
   if(offsets.length===max)return null;
   // Use an abutting final tile when the remaining extent is exactly a viewport.
   const start=length-edge===size?edge:edge-size+step;
   offsets.push(start);
   edge=start+size;
 }
 return offsets;
}

// Row-major CSS clips. Small scrollports use zero overlap when the requested
// overlap would leave no forward step.
export function planTiles({document,viewport,overlap=tileOverlap,max=12}){
 if(![document.width,document.height,viewport.width,viewport.height,max].every(n=>position(n)&&n>0)||
    !position(overlap))return {status:"CAPTURE_LIMIT"};
 const columns=tileOffsets(document.width,viewport.width,overlap,max);
 const rows=tileOffsets(document.height,viewport.height,overlap,max);
 if(!columns||!rows||columns.length*rows.length>max)return {status:"CAPTURE_LIMIT"};
 const tiles=[];
 for(const y of rows){
   for(const x of columns){
     tiles.push({index:tiles.length,x,y,width:Math.min(viewport.width,document.width-x),
       height:Math.min(viewport.height,document.height-y)});
   }
 }
 return tiles;
}

function tileMetadata(tile,plan,rect,columns){
 const left=tile.x?plan[tile.index-1]:null;
 const above=tile.y?plan[tile.index-columns]:null;
 return {...tile,x:rect.x+tile.x,y:rect.y+tile.y,
   overlap_x:left?left.x+left.width-tile.x:0,overlap_y:above?above.y+above.height-tile.y:0};
}

function renderMetadata(viewport,dpr,method,layoutChanged=false){
 return {css_viewport:{width:viewport.width,height:viewport.height},dpr,scale:dpr,
   method,upscaled:false,layout_changed:layoutChanged};
}

export function presetMetrics({width,height},preset){
 const deviceScaleFactor=preset.width/width;
 return Math.abs(height*deviceScaleFactor-preset.height)<=1?
   {width,height,deviceScaleFactor,mobile:false}:null;
}

function credentialOverlay(field){
 if(!field.isConnected)throw Error("Credential field detached");
 const box=field.getBoundingClientRect();
 // A field without a rendered box contributes no pixels.
 if(!box.width||!box.height)return {field,overlay:null,box};
 const overlay=document.createElement("div");
 overlay.setAttribute("data-capture-credential-overlay","");
 overlay.setAttribute("popover","manual");
 overlay.setAttribute("aria-hidden","true");
 const styles={all:"initial",position:"fixed",inset:"auto",margin:"0",
   left:box.left+"px",top:box.top+"px",width:box.width+"px",height:box.height+"px",
   background:"#ff00ff",opacity:"1","pointer-events":"none"};
 for(const [property,value] of Object.entries(styles))overlay.style.setProperty(property,value,"important");
 try{
   document.documentElement.append(overlay);
   overlay.showPopover();
   return {field,overlay,box};
 }catch(error){
   overlay.remove();
   throw error;
 }
}

function overlayStillCovers({field,overlay,box}){
 if(!field.isConnected)return false;
 const current=field.getBoundingClientRect();
 const matches=rect=>["x","y","width","height"].every(key=>Math.abs(rect[key]-box[key])<0.016);
 if(!matches(current))return false;
 if(!overlay)return true;
 const style=getComputedStyle(overlay);
 return overlay.matches(":popover-open")&&matches(overlay.getBoundingClientRect())&&
   style.backgroundColor==="rgb(255, 0, 255)"&&style.opacity==="1"&&style.visibility==="visible";
}

async function capturePreset(page,metrics,preset,{mask,maskCounts,stillCurrent}){
 if(!fits(preset,1))return {status:"CAPTURE_LIMIT"};
 const overlays=[],groups=[];
 let session,state;
 try{
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   state=await page.evaluate(layout);
   session=await page.context().newCDPSession(page);
   await session.send("Emulation.setDeviceMetricsOverride",metrics);
   if(!await page.evaluate(paintAfterScroll))return {status:"BROWSER_UNAVAILABLE"};
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   const covered=async()=>{
     const checks=[
       ...groups.map(({locator,fields})=>locator.evaluateAll((nodes,expected)=>
         nodes.length===expected.length&&expected.every(node=>nodes.includes(node)),fields)),
       ...overlays.map(overlay=>overlay.evaluate(overlayStillCovers))
     ];
     return (await Promise.all(checks)).every(Boolean);
   };
   try{
     if(!maskCounts||maskCounts.length!==mask.length)return isolationUnavailable();
     for(const [index,locator] of mask.entries()){
       const fields=await locator.elementHandles();
       groups.push({locator,fields});
       if(fields.length!==maskCounts[index])return isolationUnavailable();
       for(const field of fields)overlays.push(await field.evaluateHandle(credentialOverlay));
     }
     if(!await covered())return isolationUnavailable();
   }catch{return isolationUnavailable();}
   // The overlays must reach the compositor before the surface is captured.
   if(!await page.evaluate(paintAfterScroll))return {status:"BROWSER_UNAVAILABLE"};
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   // The viewport can differ from the preset by one output row. Specify
   // the output edges without changing the emulated CSS viewport or scale.
   // CDP clips are in document coordinates, so the visible viewport starts at the scroll offset.
   const clip={x:state.x,y:state.y,width:metrics.width,height:preset.height/metrics.deviceScaleFactor,scale:1};
   const {data}=await session.send("Page.captureScreenshot",
     {format:"png",captureBeyondViewport:false,fromSurface:true,clip});
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   try{if(!await covered())return isolationUnavailable();}
   catch{return isolationUnavailable();}
   return {status:"OK",bytes:Buffer.from(data,"base64"),expectedPixels:preset,
     render:renderMetadata(metrics,metrics.deviceScaleFactor,"C2")};
 }catch{return {status:"BROWSER_UNAVAILABLE"};}
 finally{
   let cleanupFailed=false;
   async function cleanup(action){
     try{await action();}
     catch{cleanupFailed=true;}
   }
   await Promise.all(overlays.map(async overlay=>{
     await cleanup(()=>overlay.evaluate(({overlay})=>overlay?.remove()));
     await cleanup(()=>overlay.dispose());
   }));
   await Promise.all(groups.flatMap(({fields})=>fields.map(field=>cleanup(()=>field.dispose()))));
   if(session){
     // Clearing an active override makes the page fire one `resize` (measured), which re-renders applications and
     // loses refs. Disabling the override with zero metrics first restores width, height and DPR without that
     // event; the clear afterwards only empties the override state.
     const reset=()=>session.send("Emulation.setDeviceMetricsOverride",{width:0,height:0,deviceScaleFactor:0,mobile:false});
     const clear=()=>session.send("Emulation.clearDeviceMetricsOverride");
     try{await reset();}
     catch{cleanupFailed=true;await cleanup(reset);}
     try{await clear();}
     catch{cleanupFailed=true;await cleanup(clear);}
     await cleanup(()=>session.detach());
   }
   if(state)await cleanup(async()=>{
     if(await stillCurrent())await page.evaluate(scrollWindow,{x:state.x,y:state.y});
   });
   if(cleanupFailed)return {status:"BROWSER_UNAVAILABLE"};
 }
}

function scrollWindow({x,y}){
 window.scrollTo({left:x,top:y,behavior:"instant"});
}

// Keep the actual ancestor nodes and their original positions in the page.
function elementScrollState(node,viewport){
 const ports=[];
 const size={...viewport};
 for(let parent=node.assignedSlot??node.parentNode;parent&&parent!==document;
     parent=parent.assignedSlot??parent.parentNode??parent.host){
   if(!(parent instanceof Element)||parent===document.scrollingElement)continue;
   const style=getComputedStyle(parent);
   const horizontal=style.overflowX!=="visible"&&parent.scrollWidth>parent.clientWidth;
   const vertical=style.overflowY!=="visible"&&parent.scrollHeight>parent.clientHeight;
   if(!horizontal&&!vertical)continue;
   ports.push({parent,horizontal,vertical,x:parent.scrollLeft,y:parent.scrollTop});
   if(horizontal)size.width=Math.min(size.width,parent.clientWidth);
   if(vertical)size.height=Math.min(size.height,parent.clientHeight);
 }
 function point(tile){
   const box=node.getBoundingClientRect();
   return {x:Math.floor(box.left)+tile.x,y:Math.floor(box.top)+tile.y};
 }
 return {size,scroll(tile){
   for(const {parent,horizontal,vertical} of ports){
     const box=parent.getBoundingClientRect(),{x,y}=point(tile);
     parent.scrollTo({left:parent.scrollLeft+(horizontal?x-box.left-parent.clientLeft:0),
       top:parent.scrollTop+(vertical?y-box.top-parent.clientTop:0),behavior:"instant"});
   }
   const {x,y}=point(tile);
   window.scrollTo({left:scrollX+x,top:scrollY+y,behavior:"instant"});
 },clip(tile){
   if(!node.isConnected)return null;
   const {x,y}=point(tile);
   for(const {parent,horizontal,vertical} of ports){
     const box=parent.getBoundingClientRect();
     const left=box.left+parent.clientLeft,top=box.top+parent.clientTop;
     if(horizontal&&(x<left||x+tile.width>left+parent.clientWidth)||
        vertical&&(y<top||y+tile.height>top+parent.clientHeight))return null;
   }
   return {x,y,width:tile.width,height:tile.height};
 },restore(){
   for(const {parent,x,y} of ports)parent.scrollTo({left:x,top:y,behavior:"instant"});
 }};
}

async function captureTiles(page,rect,viewport,{target,options,dpr,stillCurrent}){
 const scroll=await target?.evaluateHandle(elementScrollState,viewport);
 try{
   const size=scroll?await scroll.evaluate(state=>state.size):viewport;
   const plan=planTiles({document:rect,viewport:size});
   if(!Array.isArray(plan))return plan;
   if(plan.length>captureArtifactLimits.maxItems)return {status:"ARTIFACT_LIMIT"};
   if(plan.some(tile=>!fits(tile,dpr)))return {status:"CAPTURE_LIMIT"};
   const render=renderMetadata(viewport,dpr,"scroll_clip");
   const deadline=performance.now()+options.timeout;
   const columns=plan.filter(tile=>tile.y===0).length;
   const captures=[];
   let totalBytes=0;
   for(const tile of plan){
     if(!await stillCurrent())return {status:"FORBIDDEN"};
     const x=rect.x+tile.x,y=rect.y+tile.y;
     if(scroll)await scroll.evaluate((state,tile)=>state.scroll(tile),tile);
     else await page.evaluate(scrollWindow,{x,y});
     if(!await page.evaluate(paintAfterScroll))return {status:"BROWSER_UNAVAILABLE"};
     const clip=scroll?await scroll.evaluate((state,tile)=>state.clip(tile),tile):
       await page.evaluate(({x,y,width,height})=>({x:x-scrollX,y:y-scrollY,width,height}),
         {x,y,width:tile.width,height:tile.height});
     if(!await stillCurrent())return {status:"FORBIDDEN"};
     if(!clip||clip.x<0||clip.y<0||!inside(clip,viewport))return {status:"CAPTURE_LIMIT"};
     const timeout=Math.ceil(deadline-performance.now());
     if(timeout<=0)return {status:"BROWSER_UNAVAILABLE"};
     const bytes=await page.screenshot({...options,clip,timeout});
     if(!await stillCurrent())return {status:"FORBIDDEN"};
     totalBytes+=bytes.length;
     if(bytes.length>captureArtifactLimits.maxBytes||totalBytes>captureArtifactLimits.maxStoredBytes)
       return {status:"ARTIFACT_LIMIT"};
     captures.push({bytes,expected:{width:tile.width,height:tile.height},
       tile:tileMetadata(tile,plan,rect,columns)});
   }
   return captures.length===1?{status:"OK",...captures[0],render,dpr}:
     {status:"OK",captures,render,dpr};
 }finally{
   if(scroll){
     try{if(await stillCurrent())await scroll.evaluate(state=>state.restore());}
     finally{await scroll.dispose();}
   }
 }
}

export async function renderOriginalPng(page,input,{locator,element,mask,maskCounts,dpr,stillCurrent,timeout}){
 if(!mask?.length)return isolationUnavailable();
 const viewport=page.viewportSize(),resolution=resolutions[input.resolution];
 if(!viewport)return {status:"CAPTURE_LIMIT"};
 // The override reset restores the default scale only, so C2 applies to contexts running at DPR 1.
 const metrics=resolution&&dpr===1?presetMetrics(viewport,resolution):null;
 if(metrics)return capturePreset(page,metrics,resolution,{mask,maskCounts,stillCurrent});
 const resized=resolution?{width:resolution.width/dpr,height:resolution.height/dpr}:null;
 const changesViewport=!!resized&&(viewport.width!==resized.width||viewport.height!==resized.height);
 const tiled=input.kind==="full_page"||input.kind==="tile";
 const options={type:"png",scale:"device",animations:"disabled",timeout,mask};
 const target=element??locator;
 const restoreScroll=changesViewport||!!target||tiled;
 const state=restoreScroll?await page.evaluate(layout):null;
 if(!await stillCurrent())return {status:"FORBIDDEN"};
 try{
   if(changesViewport){
     await page.setViewportSize(resized);
     if(!await stillCurrent())return {status:"FORBIDDEN"};
     if(!await page.evaluate(paintAfterScroll))return {status:"BROWSER_UNAVAILABLE"};
   }
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   const render=renderMetadata(resized??viewport,dpr,changesViewport?"C0":"native",
     changesViewport&&viewport.width!==resized.width);
   if(target){
     if(locator&&await locator.count()!==1)return {status:"CONTROL_NOT_OBSERVED"};
     const bounds=await target.boundingBox({timeout});
     if(!bounds||bounds.width<1||bounds.height<1)return {status:"CAPTURE_LIMIT"};
     if(bounds.width>viewport.width||bounds.height>viewport.height){
       const rect={x:0,y:0,width:Math.ceil(bounds.width),height:Math.ceil(bounds.height)};
       return await captureTiles(page,rect,viewport,{target,options,dpr,stillCurrent});
     }
     if(!fits(bounds,dpr))return {status:"CAPTURE_LIMIT"};
     return {status:"OK",bytes:await target.screenshot(options),render};
   }
   if(tiled){
     const rect=input.rect??{x:0,y:0,width:state.width,height:state.height};
     if(!inside(rect,state))return {status:"CAPTURE_LIMIT"};
     return await captureTiles(page,rect,viewport,{options,dpr,stillCurrent});
   }
   const bounds=resized??viewport,clip=input.rect;
   if(!fits(clip??bounds,dpr)||(clip&&!inside(clip,bounds)))return {status:"CAPTURE_LIMIT"};
   return {status:"OK",bytes:await page.screenshot({...options,...(clip?{clip}:{})}),
     expected:clip??bounds,dpr,render};
 }catch(error){
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   throw error;
 }finally{
   if(changesViewport)await page.setViewportSize(viewport);
   if(restoreScroll&&await stillCurrent())
     await page.evaluate(scrollWindow,{x:state.x,y:state.y});
 }
}
