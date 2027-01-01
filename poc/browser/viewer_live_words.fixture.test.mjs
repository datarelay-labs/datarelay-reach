// What the viewer of a live session says, in real Chromium against a server that only answers: whose Work it shows and which others can be
// chosen, that a picture at rest is live, when the line is broken, and how every ending leads back. VIEWER_SHOTS keeps the pictures.
import {after,before,test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {join} from "node:path";
import {chromium} from "playwright";
import {liveHtml,liveScript,loginCss} from "../mcp/native_login_view.mjs";

const shots=process.env.VIEWER_SHOTS,ID="11111111-1111-4111-8111-111111111111",OTHER="22222222-2222-4222-8222-222222222222";
let browser;
before(async()=>{browser=await chromium.launch();});
after(async()=>{await browser?.close();});

async function open(t,{state,views=[],width=1440,height=900,busy=0}){
 const world={state,views,busy,sized:[],silent:false,status:200,run:null};
 const painter=await (await browser.newContext({viewport:{width:1280,height:720}})).newPage();
 await painter.setContent("<body style='margin:0;font:20px system-ui;background:#eef2f5'><header style='background:#16303f;color:#fff;padding:18px 28px'>Harbor console</header><p style='padding:28px'>14 arrivals, 9 departures</p>");
 let picture=await painter.screenshot({type:"jpeg"}),size=[1280,720],push=null;
 const frame=(sequence)=>{const head=Buffer.alloc(12);head.writeUInt32BE(picture.length,0);head.writeUInt32BE(sequence,4);head.writeUInt16BE(size[0],8);head.writeUInt16BE(size[1],10);return Buffer.concat([head,picture]);};
 const server=http.createServer(async(req,res)=>{
  const at=req.url.split("/").at(-1);
  if(world.silent&&["state","views","stream"].includes(at))return;
  const json=value=>{res.setHeader("content-type","application/json");res.end(JSON.stringify(value));};
  if(at==="view.js"){res.setHeader("content-type","text/javascript");return res.end(liveScript);}
  if(at==="view.css"){res.setHeader("content-type","text/css");return res.end(loginCss);}
  if(at==="state"){if(world.status!==200){res.writeHead(world.status,world.run?{"x-reach-run":world.run}:{});return res.end();}return json(world.state);}
  if(at==="views")return json({views:world.views});
  if(at==="viewport"){
   let body="";for await(const part of req)body+=part;
   world.sized.push([req.headers["x-reach-page"]?.length,JSON.parse(body)]);
   if(world.busy){world.busy--;res.writeHead(409);return res.end();}
   const want=JSON.parse(body);
   // The test may be over while the window still asks for its shape: then there is nothing left to paint.
   try{await painter.setViewportSize(want);picture=await painter.screenshot({type:"jpeg"});size=[want.width,want.height];push?.();}
   catch(error){if(!painter.isClosed())throw error;}
   res.writeHead(204);return res.end();
  }
  if(at==="stream"){
   if(world.state.ended)return res.writeHead(404).end();
   res.writeHead(200,{"x-reach-view":"watch","x-isoc-viewer-stream":ID});
   let sequence=0;push=()=>res.write(frame(++sequence));push();
   world.end=()=>res.destroy();return;
  }
  if(req.url.startsWith("/native-login/")&&req.url.endsWith("/")){res.setHeader("content-type","text/html");return res.end(liveHtml);}
  if(at.startsWith("ready"))return res.writeHead(425).end();
  res.writeHead(404).end();
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const context=await browser.newContext({viewport:{width,height}}),view=await context.newPage();
 t.after(async()=>{await context.close();await painter.context().close();server.closeAllConnections();server.close();});
 await view.goto(`http://127.0.0.1:${server.address().port}/native-login/${ID}/`);
 return {view,world,shot:name=>shots&&view.screenshot({path:join(shots,name+".png")})};
}
const AI={control:"ai",mine:false,working:false,idle_s:2,run:"one",client:"Night shift ChatGPT",work:"Case review",work_key:"k1",app:{key:"harbor",name:"Harbor console"},origin:"https://console.harbor.example"};
const words=view=>view.locator("#watching-text").innerText();
const until=async(read,match,label)=>{let last;for(let i=0;i<120;i++){last=await read();if(match(last))return last;await new Promise(resolve=>setTimeout(resolve,100));}assert.fail(label+": "+JSON.stringify(last));};

test("the bar says whose Work it is, what that AI does and that the picture is live, and the page takes the window's shape once",{timeout:60000},async t=>{
 const {view,world,shot}=await open(t,{state:AI});
 await until(()=>view.locator("#whose").innerText(),text=>text==="Night shift ChatGPT · Case review","whose Work");
 await until(()=>words(view),text=>text==="Night shift ChatGPT has control. You are watching. Live.","live");
 await until(()=>world.sized.length,count=>count===1,"asked for one shape");
 const stage=await view.locator("#stage").boundingBox();
 assert.deepEqual(world.sized[0],[36,{width:Math.round(stage.width),height:Math.round(stage.height)}]);
 await until(()=>view.locator("#screen").boundingBox(),box=>box&&Math.abs(box.height-stage.height)<3&&Math.abs(box.width-stage.width)<3,"the picture fills the window");
 await shot("live-1-watching");
 // A window that is changed later changes only the picture.
 await view.setViewportSize({width:1200,height:800});
 await view.waitForTimeout(2500);
 assert.equal(world.sized.length,1);
 await view.setViewportSize({width:1440,height:900});
 world.state={...AI,working:true,idle_s:0};
 await view.evaluate(()=>{changed-=130000;});
 await until(()=>words(view),text=>text==="Night shift ChatGPT is working. Live: no change for 2 minutes.","working, and the picture stands");
 world.state={...AI,idle_s:190};
 await until(()=>words(view),text=>text==="Night shift ChatGPT has been idle for 3 minutes. Live: this is the page's last state.","idle, and not broken");
 assert.equal(await view.locator("#readiness").evaluate(e=>e.scrollHeight<=e.clientHeight+3),true,"it is read whole");
 assert.equal(await view.locator("#views-choice").isVisible(),false,"one session: nothing to choose");
 await shot("live-2-idle");
});

test("a window whose shape was refused while the AI was busy asks again by itself, though the picture stands still",{timeout:60000},async t=>{
 const {view,world}=await open(t,{state:{...AI,working:true},busy:2});
 await until(()=>world.sized.length,count=>count===3,"asked again");
 const stage=await view.locator("#stage").boundingBox();
 await until(()=>view.locator("#screen").boundingBox(),box=>box&&Math.abs(box.height-stage.height)<3,"the picture fills the window");
 await view.waitForTimeout(4000);
 assert.equal(world.sized.length,3,"and no more than that");
});

test("a window that nobody sees does not ask for its shape",{timeout:60000},async t=>{
 const {view,world}=await open(t,{state:{...AI,working:true},busy:1});
 await until(()=>world.sized.length,count=>count===1,"asked once");
 const show=hidden=>view.evaluate(hidden=>{Object.defineProperty(document,"visibilityState",{configurable:true,get:()=>hidden?"hidden":"visible"});Object.defineProperty(document,"hidden",{configurable:true,get:()=>hidden});document.dispatchEvent(new Event("visibilitychange"));},hidden);
 await show(true);
 await view.waitForTimeout(5000);
 assert.equal(world.sized.length,1);
 await show(false);
 await until(()=>world.sized.length,count=>count===2,"asked again when it is seen");
});

test("of several open sessions the shown one is named and another can be chosen",{timeout:60000},async t=>{
 const views=[{href:`/native-login/${ID}/`,client:AI.client,work:AI.work,key:"k1",app:"Harbor console",app_key:"harbor"},{href:`/native-login/${OTHER}/`,client:"Claude",work:"Weekly report",key:"k2",app:"Harbor console",app_key:"harbor"}];
 for(const width of [1440,1280]){
  const {view,shot}=await open(t,{state:AI,views,width,height:width===1440?900:720});
  await view.locator("#views").waitFor();
  assert.deepEqual(await view.locator("#views option").allTextContents(),["Night shift ChatGPT · Case review · Harbor console","Claude · Weekly report · Harbor console"]);
  assert.equal(await view.locator("#views").inputValue(),views[0].href);
  assert.ok(await view.locator("#bar").evaluate(bar=>bar.scrollWidth<=bar.clientWidth),"the bar holds it");
  await shot("live-3-choice-"+width);
  await view.locator("#views").selectOption(views[1].href);
  await view.waitForURL("**/"+OTHER+"/");
 }
});

test("two sessions that read alike can be told apart",{timeout:60000},async t=>{
 const one={client:AI.client,work:AI.work,app:"Harbor console",app_key:"harbor"};
 const views=[{href:`/native-login/${ID}/`,key:"aaaaaa111",...one},{href:`/native-login/${OTHER}/`,key:"bbbbbb222",...one},{href:`/native-login/${OTHER}x/`,key:"cccccc333",...one,work:"Another"}];
 const {view}=await open(t,{state:AI,views});
 await view.locator("#views").waitFor();
 const name="Night shift ChatGPT · Case review · Harbor console";
 assert.deepEqual(await view.locator("#views option").allTextContents(),[name+" · aaaaaa",name+" · bbbbbb",name.replace("Case review","Another")]);
});

test("a line that is broken is said after ten seconds, with a way to try again",{timeout:60000},async t=>{
 const {view,world,shot}=await open(t,{state:AI});
 await until(()=>words(view),text=>text.includes("Live."),"live");
 assert.equal(await view.locator("#retry").isVisible(),false);
 world.silent=true;
 await until(()=>view.locator("#status").innerText(),text=>/^No answer from Reach for 1\d seconds\. The picture may be old\.$/u.test(text),"told");
 assert.equal(await view.locator("#retry").isVisible(),true);
 await shot("live-4-no-answer");
});

test("what is offered after the end is the same Work, or says that it is another one",{timeout:60000},async t=>{
 const at=(key,work=AI.work)=>({href:`/native-login/${OTHER}/`,client:AI.client,work,key,app:AI.app.name,app_key:AI.app.key});
 for(const [views,says] of [
  [[at("k1")],"Open viewer"],
  // The same name, and still another Work.
  [[at("k2")],"Open Case review"],
  [[at("k2","Weekly report"),at("k1")],"Open viewer"],
  [[{...at("k3"),client:"Claude"}],null],
  // Another application of this Work, with the same name.
  [[{...at("k1"),app_key:"harbor-2"}],null]]){
  const {view,world}=await open(t,{state:AI});
  await until(()=>view.locator("#whose").innerText(),Boolean,"open");
  Object.assign(world,{views,state:{control:"none",ended:"work_ended",saved:true,run:"one",app:AI.app,client:AI.client,work:AI.work,work_key:"k1"}});
  await view.locator("#notice").waitFor();
  if(says)assert.equal(await until(()=>view.locator("#again").innerText(),text=>text===says,says),says);
  else{await view.waitForTimeout(500);assert.equal(await view.locator("#again").isVisible(),false);}
 }
});

test("every ending says what became of the sign-in and leads back to the application",{timeout:90000},async t=>{
 for(const [ended,saved,title,text] of [["work_ended",true,"Work ended",/Your sign-in is saved/u],["expired",false,"Session expired",/No sign-in is saved/u]]){
  const {view,world,shot}=await open(t,{state:AI});
  await until(()=>view.locator("#whose").innerText(),Boolean,"open");
  world.state={control:"none",ended,saved,run:"one",app:AI.app};
  await view.locator("#notice").waitFor();
  assert.equal(await view.locator("#notice-title").innerText(),title);
  assert.match(await view.locator("#notice-text").innerText(),text);
  assert.equal(await view.locator("#back").innerText(),"Back to Harbor console");
  assert.equal(await view.locator("#back").getAttribute("href"),"/native-login/member/portal/?app=harbor");
  assert.equal(await view.locator("#portal").isVisible(),true);
  await shot("live-5-"+ended);
 }
 // The link is unknown because Reach started anew, or because the person signed out: which of the two is known.
 for(const [run,title] of [["two","Reach was restarted"],["one","This viewer has ended"]]){
  const {view,world}=await open(t,{state:AI});
  await until(()=>view.locator("#whose").innerText(),Boolean,"open");
  Object.assign(world,{status:404,run});
  await view.locator("#notice").waitFor();
  assert.equal(await view.locator("#notice-title").innerText(),title);
  assert.equal(await view.locator("#back").isVisible(),true);
 }
});
