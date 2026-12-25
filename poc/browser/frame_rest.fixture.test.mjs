import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {readFileSync} from "node:fs";
import {EventEmitter,once} from "node:events";
import {spawn} from "node:child_process";
import {mkdtemp,rm} from "node:fs/promises";
import {chromium} from "playwright";
import {bindPlaywrightSession} from "./playwright_session.mjs";
import {createFrameRest} from "./frame_rest.mjs";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {createEffectGate} from "./effect_gate.mjs";
import {browserProcessTable,reapBrowserProcesses} from "./browser_runtime_cleanup.mjs";

// An open page that moves (a map, a chart, a spinner) drew sixty frames a second for as long as its session lived, also when
// nobody used it. The browser now draws nothing while it is not used, and the application inside goes on.
const html=`<!doctype html><title>moving</title><style>@keyframes m{to{transform:translateX(600px)}}
 .box{width:90px;height:90px;background:linear-gradient(red,blue);animation:m 1s infinite alternate}
 .once{width:10px;height:10px;transition:opacity 5s}</style>
 <button id="go" onclick="window.pressed=(window.pressed||0)+1">Go</button><button onclick="window.open('/second')">Open</button>
 <div class="box"></div><canvas width="600" height="300"></canvas><script>
 window.frames_=0;window.ticks=0;window.polls=0;const c=document.querySelector("canvas").getContext("2d");
 (function draw(){window.frames_++;c.fillStyle="hsl("+window.frames_%360+",80%,50%)";c.fillRect(0,0,600,300);requestAnimationFrame(draw);})();
 setInterval(()=>window.ticks++,50);setInterval(()=>fetch("/poll").then(()=>window.polls++),200);</script>`;
const state=pid=>/^\d+ \(.*\) (\S)/su.exec(readFileSync("/proc/"+pid+"/stat","utf8"))[1];
const until=async(what,condition,ms=20000)=>{
 const end=performance.now()+ms;
 while(!await condition()){assert.ok(performance.now()<end,"never: "+what);await new Promise(resolve=>setTimeout(resolve,50));}
};

async function withSession(body){
 const server=createServer((request,response)=>{response.writeHead(200,{"content-type":"text/html"});
  response.end(request.url==="/poll"?"ok":request.url==="/second"?"<title>second</title><h1>Second</h1><button>Other</button>":html);});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 const context=await chromium.launchPersistentContext("",{headless:true,chromiumSandbox:true,viewport:{width:1200,height:800}});
 const page=context.pages()[0];
 const pids=new Set();
 let binding;
 try{
  await page.goto(origin+"/");
  const tabs=createNativePageRegistry(context,origin);
  binding=bindPlaywrightSession({page,origin,context,tabs,generic:true,publicContext:true,effectGate:createEffectGate(),
   revokeHuman:async()=>true,closeBrowser:()=>context.close(),loginTtlMs:60000,sessionTtlMs:60000,
   frameRest:{restAfterMs:400,recheckMs:100,longestWaitMs:1500,signal:(pid,name)=>{pids.add(pid);process.kill(pid,name);}}});
  const {ui}=binding.listPages()[0];
  // Read through the page itself, not through a call of the session: that is what must not wake the browser.
  const counts=()=>page.evaluate(()=>({frames:window.frames_,ticks:window.ticks,polls:window.polls,pressed:window.pressed??0}));
  const resting=()=>until("rest",()=>[...pids].some(pid=>state(pid)==="T"));
  await body({ui,page,context,binding,counts,pids,resting,origin});
 }finally{await binding?.dispose();await context.close().catch(()=>{});server.close();}
 return pids;
}

test("a browser nobody uses draws no frames while the application in it goes on, and the next call finds it moving",{timeout:90000},async()=>{
 await withSession(async({ui,counts,pids,resting})=>{
  assert.equal((await ui.observe({view:"interactive"})).status,"OK");
  await resting();
  assert.equal(pids.size,1,"one process is paused, the one that makes the frames");
  const before=await counts();
  await new Promise(resolve=>setTimeout(resolve,2000));
  const after=await counts();
  assert.ok(after.frames-before.frames<=1,"frames drawn at rest: "+(after.frames-before.frames));
  assert.ok(after.ticks-before.ticks>=20,"timers go on: "+(after.ticks-before.ticks));
  assert.ok(after.polls-before.polls>=5,"requests go on: "+(after.polls-before.polls));
  // A call finds the page alive: it is seen, pressed once and captured.
  const seen=await ui.observe({view:"interactive"});
  const go=seen.data.items.find(item=>item.name==="Go");
  const pressed=await ui.act_ref({revision:seen.data.revision,ref:go.ref,kind:"click"});
  assert.equal(pressed.status,"OK",JSON.stringify(pressed));
  assert.equal((await counts()).pressed,1);
  assert.ok((await counts()).frames>after.frames,"frames are drawn again");
  // And it rests again.
  await resting();
 });
});

test("a call after a rest sees what the page would have drawn meanwhile",{timeout:90000},async()=>{
 await withSession(async({ui,page,resting})=>{
  // Data comes in on a timer and is put on the page in the next frame, as many lists and tables do.
  await page.evaluate(()=>{const row=document.body.appendChild(document.createElement("button"));window.held=0;
   setInterval(()=>{window.held++;requestAnimationFrame(()=>{row.textContent="Row "+window.held;});},100);});
  await ui.observe({view:"interactive"});
  await resting();
  const shown=()=>page.evaluate(()=>+[...document.querySelectorAll("button")].at(-1).textContent.slice(4));
  await new Promise(resolve=>setTimeout(resolve,1500));
  const before=await page.evaluate(()=>window.held);
  assert.ok(before-await shown()>=5,"the page waits with its frames");
  const seen=await ui.observe({view:"interactive"});
  const row=+seen.data.items.find(item=>item.name.startsWith("Row ")).name.slice(4);
  assert.ok(row>=before,row+" is older than "+before);
 });
});

test("a tab the application opens at rest is there and usable for the next call",{timeout:90000},async()=>{
 await withSession(async({ui,page,context,binding,resting})=>{
  await ui.observe({view:"interactive"});
  await resting();
  await page.evaluate(()=>{window.open("/second");});
  await until("the second tab",()=>binding.listPages().length===2);
  const second=binding.listPages()[1].ui;
  const seen=await second.observe({view:"interactive"});
  assert.equal(seen.status,"OK",JSON.stringify(seen).slice(0,300));
  assert.deepEqual(seen.data.items.map(item=>item.name),["Other"]);
  assert.equal(context.pages().length,2);
 });
});

test("closing at rest lets the browser go on first, so nothing of it stays",{timeout:60000},async()=>{
 const started=[];
 const pids=await withSession(async({ui,binding,resting})=>{
  await ui.observe({view:"interactive"});
  await resting();
  const at=performance.now();
  await binding.dispose();
  started.push(performance.now()-at);
 });
 assert.ok(started[0]<5000,"closed in "+started[0]);
 for(const pid of pids)assert.throws(()=>state(pid),undefined,"the paused process is gone");
});

test("a worker that is killed at rest leaves a paused process that the cleanup of its profile removes",{timeout:60000},async()=>{
 const profile=await mkdtemp("/dev/shm/isoc-playwright-");
 let child;
 try{
  // The product's worker opens its browser in the profile directory, so everything of it is found there.
  child=spawn(process.execPath,["--input-type=module","-e",`import {chromium} from "playwright";import {createFrameRest} from "./frame_rest.mjs";
   const cwd=process.cwd(),context=await(async()=>{process.chdir(process.argv[1]);try{return await chromium.launchPersistentContext(process.argv[1]+"/user",{headless:true,chromiumSandbox:true});}finally{process.chdir(cwd);}})();
   createFrameRest({context,restAfterMs:100,recheckMs:50,signal:(pid,name)=>{process.kill(pid,name);console.log(pid);}}).start();setInterval(()=>{},1000);`,profile],
   {cwd:import.meta.dirname,stdio:["ignore","pipe","inherit"]});
  const pid=+(await once(child.stdout,"data"))[0];
  // The signal is sent; the process stops when the system next lets it run.
  await until("the process is paused",()=>state(pid)==="T");
  child.kill("SIGKILL");
  await once(child,"exit");
  await until("the rest of the browser ends with its worker",async()=>(await browserProcessTable(profile)).filter(row=>row.owned).length<=1);
  await reapBrowserProcesses(profile);
  // An ended process keeps its entry for the moment until its new parent has collected it; what may not stay is a paused one.
  await until("the paused process is gone",()=>{try{return state(pid)==="Z";}catch{return true;}});
 }finally{
  // A worker that outlives a failed check would hold the whole run.
  child?.kill("SIGKILL");
  await rm(profile,{recursive:true,force:true});
 }
});

test("a page that waits for the paused process in its own code gets its frames back, and its timers go on",{timeout:90000},async()=>{
 await withSession(async({ui,page,counts,pids})=>{
  assert.equal(await page.evaluate(()=>{const gl=document.createElement("canvas").getContext("webgl");
   window.reads=0;setInterval(()=>{gl?.clear(gl.COLOR_BUFFER_BIT);gl?.readPixels(0,0,1,1,gl.RGBA,gl.UNSIGNED_BYTE,new Uint8Array(4));window.reads++;},50);return gl!==null;}),true);
  await ui.observe({view:"interactive"});
  await until("rest",()=>pids.size>0);
  const [pid]=pids;
  // The first silence can be a slow machine, the second is the page.
  let silences=0,paused=true;
  await until("the frames go on for good",()=>{
   const now=state(pid)==="T";
   if(paused&&!now)silences++;
   paused=now;
   return silences===2;
  });
  const before=await counts();
  await new Promise(resolve=>setTimeout(resolve,3000));
  const after=await counts();
  assert.ok(after.ticks-before.ticks>=20&&after.frames-before.frames>5,JSON.stringify({before,after}));
  assert.notEqual(state(pid),"T","it is not tried again at once");
 });
});

// The rules without a browser: who may pause what, and when.
function rules({processes=[{type:"browser",id:10},{type:"GPU",id:20}],command="chrome\0--type=gpu-process\0",...options}={}){
 const context=new EventEmitter(),signals=[];
 context.pages=()=>options.pages??[];
 let asked=0;
 context.browser=()=>({newBrowserCDPSession:async()=>({send:async()=>{asked++;await options.answer?.();return {processInfo:processes};}})});
 const rest=createFrameRest({context,restAfterMs:20,recheckMs:10,longestWaitMs:200,signal:(pid,name)=>signals.push(name+" "+pid),
  commandLine:()=>command,...options});
 return {context,signals,rest,asked:()=>asked};
}
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
test("only the named frame process is ever paused",async()=>{
 for(const [label,options] of [["another process under that number",{command:"nginx\0-g\0"}],["no such process",{processes:[{type:"browser",id:10}]}],
  ["a number that is no process",{processes:[{type:"GPU",id:1}]}],["a browser a person has",{mayRest:()=>false}]]){
  const {rest,signals}=rules(options);
  rest.start();await wait(120);
  assert.deepEqual(signals,[],label);
  rest.close();
 }
 const {rest,signals}=rules();
 rest.start();await wait(120);
 assert.deepEqual(signals,["SIGSTOP 20"]);
 rest.close();
 assert.deepEqual(signals,["SIGSTOP 20","SIGCONT 20"]);
 await wait(60);
 assert.equal(signals.length,2,"nothing is paused after the end");
});
test("a call in progress, or one that arrives while the process is looked up, keeps the browser awake",async()=>{
 const gate=Promise.withResolvers();
 const {rest,signals,asked}=rules({answer:()=>gate.promise});
 const first=rest.hold(),second=rest.hold();
 first();first();
 await wait(80);
 assert.equal(asked(),0,"the other call still runs");
 second();
 while(!asked())await wait(5);
 const late=rest.hold();
 gate.resolve();
 await wait(40);
 assert.deepEqual(signals,[]);
 late();
 await wait(120);
 assert.deepEqual(signals,["SIGSTOP 20"]);
 rest.hold();
 assert.deepEqual(signals,["SIGSTOP 20","SIGCONT 20"],"the frames go on before the call does anything");
 rest.close();
});
test("a page that still loads is left to draw, for a bounded time",async()=>{
 const {rest,signals,context}=rules({longestWaitMs:300});
 const request={};
 context.emit("request",request);
 rest.start();
 await wait(150);
 assert.deepEqual(signals,[],"a request is open");
 await wait(400);
 assert.deepEqual(signals,["SIGSTOP 20"],"an open request does not keep it awake for ever");
 rest.close();
});
test("a page without a sign of life ends the rest, and one that is gone does not",async()=>{
 const gone={evaluate:async()=>{throw Error("closed");}},fine={evaluate:async()=>1},stuck={evaluate:()=>new Promise(()=>{})};
 const timing={aliveEveryMs:20,aliveWithinMs:20};
 const still=rules({...timing,pages:[gone,fine]});
 still.rest.start();await wait(200);
 assert.deepEqual(still.signals,["SIGSTOP 20"]);
 still.rest.close();
 const late=rules({...timing,awakeForMs:400,pages:[fine,stuck]});
 late.rest.start();await wait(300);
 assert.deepEqual(late.signals,["SIGSTOP 20","SIGCONT 20","SIGSTOP 20","SIGCONT 20"],"twice, then it stays awake");
 await wait(500);
 assert.ok(late.signals.length>=5,"it is tried again later");
 late.rest.close();
});
test("the service's own reads wake the browser but do not count as use",async()=>{
 const {rest,signals}=rules({restAfterMs:150,recheckMs:10});
 rest.start();
 await wait(100);
 rest.hold({use:false})();
 await wait(90);
 assert.deepEqual(signals,["SIGSTOP 20"],"the time without use went on");
 rest.close();
});
