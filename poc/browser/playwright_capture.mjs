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
 // A picture larger than one answer goes on at `from_tile`. An element that scrolls is taken `whole`: all that is in it.
 const tiledKind=kind==="full_page"||kind==="element"||kind==="tile";
 const elementFields=Object.hasOwn(input??{},"control")?["control"]:["revision","ref"];
 if(!kinds.has(kind)||!exact(input,["kind",...(kind==="element"?elementFields:[]),
    ...(rectangle?["rect"]:[]),...(hasResolution?["resolution"]:[]),
    ...(tiledKind&&Object.hasOwn(input,"from_tile")?["from_tile"]:[]),...(kind==="element"&&Object.hasOwn(input,"whole")?["whole"]:[])]))return false;
 if(Object.hasOwn(input,"from_tile")&&(!position(input.from_tile)||input.from_tile>=maxPlanTiles)||Object.hasOwn(input,"whole")&&input.whole!==true)return false;
 if(hasResolution&&(kind!=="viewport"||typeof input.resolution!=="string"||!Object.hasOwn(resolutions,input.resolution)))return false;
 if(!rectangle)return true;
 const rect=input.rect;
 return exact(rect,fields)&&fields.every(key=>position(rect[key]))&&rect.width>0&&rect.height>0;
}

// The size of a page is how far its window can be scrolled. A body that is a part of its own, cut off or with a bar of its own, can be
// larger than that, and no scrolling of the window brings the rest of it into the picture.
function layout(){
 const root=document.scrollingElement??document.documentElement;
 return {x:window.scrollX,y:window.scrollY,width:Math.max(root.scrollWidth,root.clientWidth),height:Math.max(root.scrollHeight,root.clientHeight)};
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
// One tile's limits, reported to the client with the refusal so the two cannot drift.
const maxPlanTiles=600,maxTileEdgePixels=3840,maxTilePixels=3840*2160;
const fits=(size,dpr)=>size&&size.width>=1&&size.height>=1&&Math.ceil(size.width*dpr)<=maxTileEdgePixels&&
 Math.ceil(size.height*dpr)<=maxTileEdgePixels&&Math.ceil(size.width*dpr)*Math.ceil(size.height*dpr)<=maxTilePixels;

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
export function planTiles({document,viewport,overlap=tileOverlap,max=maxPlanTiles}){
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
 return {...tile,total_tiles:plan.length,x:rect.x+tile.x,y:rect.y+tile.y,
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

async function capturePreset(page,metrics,preset,{stillCurrent}){
 if(!fits(preset,1))return {status:"CAPTURE_LIMIT"};
 let session,state;
 try{
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   state=await page.evaluate(layout);
   session=await page.context().newCDPSession(page);
   await session.send("Emulation.setDeviceMetricsOverride",metrics);
   if(!await page.evaluate(paintAfterScroll))return {status:"BROWSER_UNAVAILABLE"};
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   // The viewport can differ from the preset by one output row. Specify
   // the output edges without changing the emulated CSS viewport or scale.
   // CDP clips are in document coordinates, so the visible viewport starts at the scroll offset.
   const clip={x:state.x,y:state.y,width:metrics.width,height:preset.height/metrics.deviceScaleFactor,scale:1};
   const {data}=await session.send("Page.captureScreenshot",
     {format:"png",captureBeyondViewport:false,fromSurface:true,clip});
   if(!await stillCurrent())return {status:"FORBIDDEN"};
   return {status:"OK",bytes:Buffer.from(data,"base64"),expectedPixels:preset,
     render:renderMetadata(metrics,metrics.deviceScaleFactor,"C2")};
 }catch{return {status:"BROWSER_UNAVAILABLE"};}
 finally{
   let cleanupFailed=false;
   async function cleanup(action){
     try{await action();}
     catch{cleanupFailed=true;}
   }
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

/** What a container that scrolls holds, a part of it at a time where the container stands on the screen. */
function containerScrollState(node,viewport){
 const start={x:node.scrollLeft,y:node.scrollTop};
 const box=node.getBoundingClientRect(),left=box.left+node.clientLeft,top=box.top+node.clientTop;
 const x=Math.max(0,Math.ceil(left)),y=Math.max(0,Math.ceil(top));
 const size={width:Math.min(viewport.width,Math.floor(left+node.clientWidth))-x,height:Math.min(viewport.height,Math.floor(top+node.clientHeight))-y};
 return {size,whole:{width:node.scrollWidth,height:node.scrollHeight},
  scroll(tile){node.scrollTo({left:tile.x,top:tile.y,behavior:"instant"});},
  // The last part of the way cannot be scrolled to the top of the container: it is taken from where it stands then.
  clip(tile){
   if(!node.isConnected)return null;
   const at={x:x+tile.x-node.scrollLeft,y:y+tile.y-node.scrollTop};
   return at.x<x||at.y<y||at.x+tile.width>x+size.width||at.y+tile.height>y+size.height?null:{x:at.x,y:at.y,width:tile.width,height:tile.height};
  },
  restore(){node.scrollTo({left:start.x,top:start.y,behavior:"instant"});}};
}

async function captureTiles(page,rect,viewport,{target,options,dpr,stillCurrent,from=null,whole=false}){
 const scroll=await target?.evaluateHandle(whole?containerScrollState:elementScrollState,viewport);
 try{
   const {size,within}=scroll?await scroll.evaluate(state=>({size:state.size,within:state.whole})):{size:viewport};
   if(whole){
     if(size.width<50||size.height<50)return {status:"CAPTURE_LIMIT",data:{reason:"the_container_is_not_on_the_screen",next_step:"scroll it into view first (browser_act_ref kind scroll)"}};
     rect={x:0,y:0,...within};
   }
   const plan=planTiles({document:rect,viewport:size});
   const width_pixels=Math.ceil(rect.width*dpr),height_pixels=Math.ceil(rect.height*dpr);
   const dimensions={width_pixels,height_pixels,pixels:width_pixels*height_pixels};
   if(!Array.isArray(plan))return {...plan,data:{...dimensions,max_tiles:maxPlanTiles}};
   const first=from??0;
   if(first>=plan.length)return {status:"INVALID_INPUT",data:{effect:"none",field:"from_tile",reason:"beyond_the_last_tile",total_tiles:plan.length}};
   if(plan.some(tile=>!fits(tile,dpr)))return {status:"CAPTURE_LIMIT",data:{...dimensions,max_tile_dimension_pixels:maxTileEdgePixels,max_tile_pixels:maxTilePixels}};
   const render=renderMetadata(viewport,dpr,"scroll_clip");
   const deadline=performance.now()+options.timeout;
   const columns=plan.filter(tile=>tile.y===0).length;
   const captures=[];
   let totalBytes=0,slowest=0;
   for(const tile of plan.slice(first,first+captureArtifactLimits.maxItems)){
     // What there is no time for begins the next answer.
     const began=performance.now();
     if(captures.length&&began+slowest*1.5>deadline)break;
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
     // What does not fit in one answer any more begins the next one.
     if(captures.length&&totalBytes+bytes.length>captureArtifactLimits.maxStoredBytes)break;
     totalBytes+=bytes.length;
     if(bytes.length>captureArtifactLimits.maxBytes||totalBytes>captureArtifactLimits.maxStoredBytes)
       return {status:"ARTIFACT_LIMIT",data:{...dimensions,tile_bytes:bytes.length,total_bytes:totalBytes,
         max_tile_bytes:captureArtifactLimits.maxBytes,max_total_bytes:captureArtifactLimits.maxStoredBytes}};
     slowest=Math.max(slowest,performance.now()-began);
     captures.push({bytes,expected:{width:tile.width,height:tile.height},
       tile:tileMetadata(tile,plan,rect,columns)});
   }
   // Which part of the whole this is, and where the rest begins. Nothing is put together from the tiles: each is a picture of its own.
   const next=first+captures.length,told=first>0||next<plan.length||whole?{plan:{css_width:rect.width,css_height:rect.height,tile_width:size.width,tile_height:size.height,
     total_tiles:plan.length,from_tile:first,returned:captures.length,next:next<plan.length?next:null,complete:first===0&&next===plan.length}}:{};
   return captures.length===1&&plan.length===1?{status:"OK",...captures[0],render,dpr,...told}:
     {status:"OK",captures,render,dpr,...told};
 }finally{
   if(scroll){
     try{if(await stillCurrent())await scroll.evaluate(state=>state.restore());}
     finally{await scroll.dispose();}
   }
 }
}

export async function renderOriginalPng(page,input,{locator,element,dpr,stillCurrent,timeout}){
 const viewport=page.viewportSize(),resolution=resolutions[input.resolution];
 if(!viewport)return {status:"CAPTURE_LIMIT"};
 // The override reset restores the default scale only, so C2 applies to contexts running at DPR 1.
 const metrics=resolution&&dpr===1?presetMetrics(viewport,resolution):null;
 if(metrics)return capturePreset(page,metrics,resolution,{stillCurrent});
 const resized=resolution?{width:resolution.width/dpr,height:resolution.height/dpr}:null;
 const changesViewport=!!resized&&(viewport.width!==resized.width||viewport.height!==resized.height);
 const tiled=input.kind==="full_page"||input.kind==="tile";
 const options={type:"png",scale:"device",animations:"disabled",timeout};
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
     if(input.whole)return await captureTiles(page,null,viewport,{target,options,dpr,stillCurrent,from:input.from_tile,whole:true});
     if(bounds.width>viewport.width||bounds.height>viewport.height){
       const rect={x:0,y:0,width:Math.ceil(bounds.width),height:Math.ceil(bounds.height)};
       return await captureTiles(page,rect,viewport,{target,options,dpr,stillCurrent,from:input.from_tile});
     }
     if(!fits(bounds,dpr))return {status:"CAPTURE_LIMIT"};
     // The element has become smaller since the part before: there is no such part any more.
     if(input.from_tile>0)return {status:"INVALID_INPUT",data:{effect:"none",field:"from_tile",reason:"beyond_the_last_tile",total_tiles:1}};
     return {status:"OK",bytes:await target.screenshot(options),render};
   }
   if(tiled){
     const rect=input.rect??{x:0,y:0,width:state.width,height:state.height};
     if(!inside(rect,state))return {status:"CAPTURE_LIMIT"};
     return await captureTiles(page,rect,viewport,{options,dpr,stillCurrent,from:input.from_tile});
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
