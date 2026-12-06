import {chromium} from "playwright";
import {resolutions} from "../playwright_capture.mjs";

const url="https://capture-experiment.invalid/";
const viewport={width:1280,height:720};
const presets=[
 {name:"FHD@1",size:resolutions.fhd,dpr:1},
 {name:"HD720@2",size:viewport,dpr:2},
 {name:"QHD@1",size:resolutions.qhd,dpr:1},
 {name:"UHD@1",size:resolutions.uhd,dpr:1}
];
const html=`<!doctype html>
<style>
 body{margin:0;background:white;font:16px sans-serif}
 canvas,svg{display:block;width:400px;height:20px}
 #panel{display:grid;grid-template-columns:1fr;gap:8px;padding:16px}
 #secret{box-sizing:border-box;width:160px;height:30px}
 table{width:100%;border-collapse:collapse}td{padding:8px;border-bottom:1px solid #bbb}
 @media(min-width:1500px){#panel{grid-template-columns:1fr 1fr}}
</style>
<canvas data-box="canvas"></canvas><svg data-box="svg" viewBox="0 0 400 20">
 ${Array.from({length:200},(_,i)=>`<rect x="${i*2}" width="1" height="20"/>`).join("")}
</svg>
<section id="panel" data-box="panel"></section>
<table data-box="table"><tbody>${Array.from({length:150},(_,i)=>`<tr><td>Row ${i+1}</td><td>Count ${i*2}</td></tr>`).join("")}</tbody></table>
<script>
 let resizeCount=0;
 const panel=document.querySelector('#panel');
 function render(){
   panel.innerHTML='<div><button id="refresh-'+resizeCount+'" data-box="button">Refresh chart</button></div>'+
     '<input id="secret" type="password" value="fixture-capture-canary">';
 }
 function redraw(){
   const canvas=document.querySelector('canvas');
   canvas.width=400*devicePixelRatio;canvas.height=20*devicePixelRatio;
   const ctx=canvas.getContext('2d');
   ctx.scale(devicePixelRatio,devicePixelRatio);
   ctx.fillStyle='white';ctx.fillRect(0,0,400,20);
   ctx.fillStyle='black';
   for(let i=0;i<400;i+=2)ctx.fillRect(i,0,1,20);
 }
 function watchDpr(){
   matchMedia('(resolution: '+devicePixelRatio+'dppx)').addEventListener('change',()=>{
     redraw();watchDpr();
   },{once:true});
 }
 addEventListener('resize',()=>{resizeCount++;render();redraw();});
 window.resizeCount=()=>resizeCount;
 render();redraw();watchDpr();
</script>`;

const paint=page=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));

async function fixture(context){
 const page=await context.newPage();
 await page.route("**/*",route=>route.request().url()===url?
   route.fulfill({contentType:"text/html",body:html}):route.abort());
 await page.goto(url);
 await paint(page);
 return page;
}

async function layout(page){
 return page.evaluate(()=>({
   client_width:document.documentElement.clientWidth,
   dpr:devicePixelRatio,
   boxes:Object.fromEntries([...document.querySelectorAll("[data-box]")].map(node=>{
     const {x,y,width,height}=node.getBoundingClientRect();
     return [node.dataset.box,{x,y,width,height}];
   })),
   resize_count:window.resizeCount()
 }));
}

function findButton(nodes=[]){
 for(const node of nodes){
   if(node.role==="button"&&node.name==="Refresh chart")return node.ref;
   const child=findButton(node.children);
   if(child)return child;
 }
}

async function refs(page,original){
 const snapshot=await page.ariaSnapshotJSON({mode:"ai",depth:6});
 const ref=findButton(snapshot);
 if(!ref)throw Error("Fixture button has no accessibility reference");
 const originalCount=await page.locator("aria-ref="+(original??ref)).count();
 return {ref,locator_count:await page.getByRole("button",{name:"Refresh chart",exact:true}).count(),
   original_ref_count:originalCount,resolved_ref_count:await page.locator("aria-ref="+ref).count()};
}

async function cdpCapture(session,page,method,ratio){
 if(method==="C2"){
   await session.send("Emulation.setDeviceMetricsOverride",{...viewport,deviceScaleFactor:ratio,mobile:false});
   await paint(page);
 }
 await page.locator("#secret").evaluate(node=>{
   const {left,top,width,height}=node.getBoundingClientRect();
   const overlay=document.createElement("div");
   overlay.id="credential-overlay";
   Object.assign(overlay.style,{position:"fixed",left:left+"px",top:top+"px",width:width+"px",height:height+"px",
     zIndex:"2147483647",background:"#f0f",pointerEvents:"none"});
   document.body.append(overlay);
 });
 try{
   const {data}=await session.send("Page.captureScreenshot",{format:"png",captureBeyondViewport:false,
     clip:{x:0,y:0,...viewport,scale:method==="C1"?ratio:1}});
   return Buffer.from(data,"base64");
 }finally{await page.evaluate(()=>document.querySelector("#credential-overlay")?.remove());}
}

async function pngFacts(page,png,cssSize){
 const credential=await page.locator("#secret").boundingBox();
 return page.evaluate(async({encoded,cssSize,credential})=>{
   const blob=new Blob([Uint8Array.from(atob(encoded),byte=>byte.charCodeAt(0))],{type:"image/png"});
   const image=await createImageBitmap(blob);
   const {width,height}=image,canvas=new OffscreenCanvas(width,height),ctx=canvas.getContext("2d");
   ctx.drawImage(image,0,0);
   image.close();
   const sx=width/cssSize.width,sy=height/cssSize.height;
   const grayLevels=y=>{
     const row=ctx.getImageData(0,Math.floor(y*sy),Math.floor(400*sx),1).data;
     return new Set(row.filter((_,index)=>index%4===0)).size;
   };
   const {x,y,width:w,height:h}=credential;
   const left=Math.ceil((x+2)*sx),top=Math.ceil((y+2)*sy);
   const mask=ctx.getImageData(left,top,Math.floor((w-4)*sx),Math.floor((h-4)*sy)).data;
   const credential_masked=mask.every((value,index)=>value===(index%4===1?0:255));
   return {width,height,canvas_gray_levels:grayLevels(5),svg_gray_levels:grayLevels(25),credential_masked};
 },{encoded:png.toString("base64"),cssSize,credential});
}

async function measure(browser,preset,method){
 const ratio=preset.size.width*preset.dpr/viewport.width;
 const dpr=method==="C3"||method==="baseline"?ratio:method==="C0"?preset.dpr:1;
 const setupStarted=performance.now();
 const context=await browser.newContext({viewport,deviceScaleFactor:dpr,offline:true,serviceWorkers:"block"});
 try{
   const page=await fixture(context);
   const context_setup_ms=Math.round((performance.now()-setupStarted)*100)/100;
   const before=await layout(page),refsBefore=await refs(page);
   if(method==="baseline")return {method,before,after:before,resize_fired:false,
     refs_before:refsBefore,refs_after:refsBefore,ref_survived:true,png:null,context_setup_ms,elapsed_ms:null};
   const started=performance.now();
   let png,cssSize=viewport;
   if(method==="C0"||method==="C3"){
     if(method==="C0"){
       cssSize=preset.size;
       await page.setViewportSize(cssSize);
       await paint(page);
     }
     png=await page.screenshot({type:"png",scale:"device",mask:[page.locator("#secret")]});
   }else{
     // The context closes the CDP session after the post-capture measurements.
     png=await cdpCapture(await context.newCDPSession(page),page,method,ratio);
   }
   const elapsed_ms=Math.round((performance.now()-started)*100)/100;
   await paint(page);
   const after=await layout(page),refsAfter=await refs(page,refsBefore.ref);
   return {method,before,after,resize_fired:after.resize_count>before.resize_count,
     refs_before:refsBefore,refs_after:refsAfter,ref_survived:refsAfter.original_ref_count===1,
     png:{bytes:png.length,...await pngFacts(page,png,cssSize)},context_setup_ms,elapsed_ms};
 }finally{await context.close();}
}

const browser=await chromium.launch({headless:true,args:["--disable-background-networking"]});
try{
 const results=[];
 for(const preset of presets){
   const candidates=[];
   for(const method of ["baseline","C0","C1","C2","C3"])candidates.push(await measure(browser,preset,method));
   results.push({preset:preset.name,css_size:preset.size,preset_dpr:preset.dpr,candidates});
 }
 console.log(JSON.stringify({source_viewport:viewport,results},null,2));
}finally{await browser.close();}
