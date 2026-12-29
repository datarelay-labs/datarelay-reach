import {test} from "node:test";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {chromium} from "playwright";

const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const rounded=value=>Math.round(value*10)/10;
const distribution=samples=>{
 const ordered=[...samples].sort((a,b)=>a-b);
 return Object.fromEntries([50,95,99].map(p=>["p"+p,rounded(ordered[Math.ceil(ordered.length*p/100)-1])]));
};
function processTreeRss(){
 const rows=execFileSync("ps",["-eo","pid=,ppid=,rss="],{encoding:"utf8"}).trim().split("\n")
   .map(line=>line.trim().split(/\s+/u).map(Number));
 const descendants=new Set([process.pid]);
 let before;
 do{
   before=descendants.size;
   for(const [pid,ppid] of rows)if(descendants.has(ppid))descendants.add(pid);
 }while(before!==descendants.size);
 return rows.reduce((sum,[pid,,rss])=>sum+(descendants.has(pid)?rss:0),0);
}

async function measure(context,mode,decode){
 const page=await context.newPage();
 let stopped=false,frames=0,bytes=0,ready;
 const received=[];
 let timer,loop,cast;
 const first=new Promise(resolve=>{ready=resolve;});
 const started=performance.now();
 const accept=data=>{
   if(stopped)return;
   frames++;bytes+=data.length;
   if(received.length===0)ready(performance.now()-started);
   received.push({at:performance.now(),data});
 };
 const poll=async()=>{
   accept(await page.screenshot({type:"png",scale:"css",timeout:5000}));
   if(!stopped)timer=setTimeout(()=>{loop=poll();},500);
 };
 try{
   await page.setContent(`<style>body{margin:0}button{position:fixed;inset:0;width:100%;background:#934}
     button.changed{background:#286}</style><button onclick="this.classList.toggle('changed')">Toggle frame</button>`);
   const captureStart=performance.now();
   if(mode==="cast"){
     cast=await page.screencast.start({onFrame:({data,timestamp,viewportWidth,viewportHeight})=>{
       assert.equal(data.readUInt16BE(),0xffd8);
       assert.equal(viewportWidth,640);
       assert.equal(viewportHeight,480);
       assert.ok(Number.isFinite(timestamp));
       accept(data);
     }});
   }else loop=poll();
   const firstMs=await first-(captureStart-started);
   const latency=[];
   // A changed frame is recognised by its decoded pixels, never by byte inequality: Chromium can emit a
   // byte-different duplicate of the previous state, which made a digest comparison miss the real change.
   let examined=0;
   for(let index=0;index<4;index++){
     const wantChanged=index%2===0;
     const action=performance.now();
     await page.mouse.click(320,240);
     let observed=null;
     while(observed===null){
       if(performance.now()-action>5000)throw Error("Changed frame not observed");
       while(observed===null&&examined<received.length){
         const frame=received[examined++];
         if(frame.at>=action&&await decode(frame.data)===wantChanged)observed=frame.at-action;
       }
       if(observed===null)await pause(2);
     }
     latency.push(observed);
   }
   const idleFrames=frames;
   await pause(600);
   return {firstMs,latency,frames,bytes,idleFrames:frames-idleFrames};
 }finally{
   stopped=true;
   clearTimeout(timer);
   await loop;
   if(cast)await page.screencast.stop();
   await page.close();
 }
}

test("pinned Chromium emits live JPEGs and permits measuring against 500 ms PNG polling",{timeout:90000},async t=>{
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
   const decoder=await (await browser.newContext()).newPage();
   await decoder.setContent('<canvas id="c" width="64" height="48"></canvas>');
   // Centre pixel of a frame: the fixture button is #934 (red dominant) or, once toggled, #286 (green dominant).
   const decode=data=>decoder.evaluate(async encoded=>{
     const image=new Image();
     image.src="data:image/jpeg;base64,"+encoded;
     await image.decode();
     const context=document.getElementById("c").getContext("2d");
     context.drawImage(image,0,0,64,48);
     const [red,green]=context.getImageData(32,24,1,1).data;
     return green>red;
   },data.toString("base64"));
   for(const users of [1,10]){
     for(const mode of ["poll","cast"]){
       const contexts=await Promise.all(Array.from({length:users},()=>browser.newContext({
         viewport:{width:640,height:480},serviceWorkers:"block",acceptDownloads:false})));
       const cpuStart=process.cpuUsage(),time=performance.now();
       try{
         const sessions=contexts.map(context=>measure(context,mode,decode));
         let peakRss=processTreeRss();
         const sampler=setInterval(()=>{peakRss=Math.max(peakRss,processTreeRss());},500);
         let measured;
         try{measured=await Promise.all(sessions);}finally{clearInterval(sampler);}
         const cpu=process.cpuUsage(cpuStart);
         assert.ok(measured.every(session=>session.latency.length===4&&session.frames>=5&&session.bytes>0));
         t.diagnostic(JSON.stringify({users,mode,first_frame_ms:distribution(measured.map(session=>session.firstMs)),
           input_to_changed_frame_ms:distribution(measured.flatMap(session=>session.latency)),
           duration_ms:rounded(performance.now()-time),frames:measured.reduce((n,session)=>n+session.frames,0),
           idle_frames:measured.reduce((n,session)=>n+session.idleFrames,0),
           bytes:measured.reduce((n,session)=>n+session.bytes,0),node_cpu_ms:rounded((cpu.user+cpu.system)/1000),
           peak_tree_summed_rss_kib:peakRss}));
       }finally{await Promise.all(contexts.map(context=>context.close()));}
       assert.equal(browser.contexts().length,1,"only the pixel decoder context remains");
     }
   }
 }finally{await browser.close();}
});

function jpegPixels(data){
 for(let i=2;i<data.length;){
   if(data[i]!==0xff){i++;continue;}
   const marker=data[i+1];
   if(marker>=0xc0&&marker<=0xcf&&![0xc4,0xc8,0xcc].includes(marker))return {width:data.readUInt16BE(i+7),height:data.readUInt16BE(i+5)};
   i+=2+data.readUInt16BE(i+2);
 }
 return null;
}

test("pinned Chromium sign-in frames carry the viewport's own pixels only when the size is requested",{timeout:60000},async()=>{
 const browser=await chromium.launch();
 try{
   const frameFor=async options=>{
     const context=await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block",acceptDownloads:false});
     const page=await context.newPage();
     let latest;
     try{
       await page.setContent("<body style=\"margin:0;font:14px system-ui\"><h1>Sign in</h1><p>Enter your email address.</p></body>");
       await page.screencast.start({onFrame:({data})=>{latest=data;},...options});
       await page.evaluate(()=>{document.body.style.background="#fefefe";});
       for(let waited=0;!latest&&waited<5000;waited+=100)await pause(100);
       assert.ok(latest,"a frame arrives");
       return jpegPixels(latest);
     }finally{await page.screencast.stop().catch(()=>{});await context.close();}
   };
   const engineDefault=await frameFor({});
   assert.ok(engineDefault.width<1280,"the engine default downscales the frame (measured 800 px wide)");
   assert.deepEqual(await frameFor({size:{width:1280,height:720}}),{width:1280,height:720});
 }finally{await browser.close();}
});
