// The page of a desktop in a real Chromium, over a desktop of the test's own (a page whose pictures are its screen): the same shell as
// a browser's viewer, with the desktop's pictures and input behind it. `VIEWER_SHOTS` names a directory for pictures of it.
import {after,before,test} from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {readFileSync} from "node:fs";
import {chromium} from "playwright";
import {desktopHtml,desktopScript,liveHtml,loginCss} from "../mcp/native_login_view.mjs";

const PREFIX="/native-login/desktop-view",PROOF="p".repeat(43);
let browser,server,base,desk;
const said=page=>page.evaluate(()=>{
 const shown=id=>{const element=document.getElementById(id);return Boolean(element&&element.getClientRects().length);};
 return {control:document.getElementById("control").textContent,state:document.getElementById("bar").dataset.control,link:document.getElementById("bar").dataset.link,
  over:shown("notice")?document.getElementById("notice-title").textContent:null,buttons:["more","return","take","close"].filter(shown),address:document.getElementById("target").title};
});
// The first picture under the person's control is there: what they aim at is what they see.
const aimed=page=>page.waitForFunction(()=>!document.getElementById("send").disabled);
const until=async(page,ready,ms=20000)=>{const end=Date.now()+ms;for(;;){const view=await said(page);if(ready(view))return view;if(Date.now()>end)return null;await page.waitForTimeout(40);}};
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

// A desktop as the Core has it: who has control, at which epoch, the picture's revision, and what reached it.
function desktop(screen){
 const state={owner:"ai",epoch:1,held:false,working:true,idle_s:0,ended:null,inputs:[],refused:0,frames:0,revision:0,shown:"",png:null,delay:0,seen:new Set()};
 state.picture=()=>state.making=(async()=>{
  const now=await screen.evaluate(()=>document.body.innerText+document.body.dataset.mark);
  if(now!==state.shown){state.png=await screen.screenshot();state.shown=now;state.revision++;}
 })();
 state.input=async(epoch,input)=>{
  if(state.owner!=="human"||!state.held||epoch!==state.epoch){state.refused++;return "NOT_CONTROLLER";}
  state.inputs.push(input);
  if(state.delay)await pause(state.delay);
  if(input.type==="input_text")await screen.keyboard.insertText(input.text);
  if(input.type==="input_key"&&input.action!=="up"&&["Backspace","Enter"].includes(input.key))await screen.keyboard.press(input.key);
  if(input.type==="input_key"&&input.action!=="up"&&/^Key/.test(input.key))await screen.keyboard.insertText(input.key[3].toLowerCase());
  if(input.type==="input_key"&&input.action!=="up"&&input.key==="Space")await screen.keyboard.insertText(" ");
  if(input.type==="input_pointer"&&input.action==="down")await screen.mouse.click(input.x,input.y);
  return "OK";
 };
 return state;
}

before(async()=>{
 browser=await chromium.launch();
 const screen=await (await browser.newContext({viewport:{width:1600,height:900}})).newPage();
 await screen.setContent(`<style>body{margin:0;font:18px system-ui;background:#0b3b5a;color:#fff;height:900px}#w{position:absolute;left:220px;top:110px;width:1080px;height:600px;background:#fff;color:#1f2937;border-radius:6px;overflow:hidden;box-shadow:0 12px 40px #0008}
  #t{background:#e5e7eb;padding:10px 16px;font-weight:600}#w textarea{width:1040px;height:470px;margin:14px;border:1px solid #cbd5e1;font:20px/1.5 system-ui;padding:12px}#b{position:absolute;bottom:0;left:0;right:0;height:48px;background:#082f49;padding:12px 18px;box-sizing:border-box}</style>
  <div id=w><div id=t>Work notes</div><textarea oninput="document.body.dataset.mark=this.value"></textarea></div><div id=b>Synthetic desktop &nbsp; <span id=n>0</span></div>`);
 desk=desktop(screen);
 desk.screen=screen;
 desk.moves=setInterval(()=>{if(desk.owner==="ai"&&desk.working)void screen.evaluate(()=>{const n=document.getElementById("n");n.textContent=String(Number(n.textContent)+1);}).catch(()=>{});},400);
 server=http.createServer(async(request,response)=>{
  const {pathname,searchParams}=new URL(request.url,"http://x");
  const send=(code,type,body,headers={})=>{response.writeHead(code,{"content-type":type,"cache-control":"no-store",
   "content-security-policy":"default-src 'none'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; form-action 'none'",...headers});response.end(body);};
  const data=(code,value)=>send(code,"application/json",JSON.stringify(value));
  if(pathname===PREFIX+"/app.js")return send(200,"text/javascript",desktopScript);
  if(pathname===PREFIX+"/view.css")return send(200,"text/css",loginCss);
  if(pathname.endsWith("reach-favicon.svg"))return send(200,"image/svg+xml",readFileSync(new URL("../reach-core/portal-ui/assets/brand/reach-favicon.svg",import.meta.url)));
  if(pathname===PREFIX+"/TOKEN")return send(200,"text/html; charset=utf-8",desktopHtml.replaceAll("REACH_BASE",PREFIX).replace("REACH_PROOF",PROOF).replace("REACH_NAME","Finance desktop"));
  if(request.headers["x-viewer-proof"]!==PROOF)return send(400,"text/html","");
  let body="";for await(const chunk of request)body+=chunk;
  const action=pathname.split("/").at(-1);
  if(action==="state")return data(200,desk.ended?{control:"none",ended:desk.ended}:{control:desk.owner==="human"?"person":"ai",mine:desk.held,working:desk.working,idle_s:desk.idle_s,keeps_s:290,epoch:desk.epoch});
  if(action==="frame"){
   desk.frames++;
   if(desk.ended)return data(409,{status:"NOT_READY"});
   await desk.picture();
   if(Number(searchParams.get("since"))>=desk.revision){response.writeHead(204);return response.end();}
   return send(200,"image/png",desk.png,{"x-frame-revision":String(desk.revision),"x-controller-owner":desk.owner,"x-controller-epoch":String(desk.epoch)});
  }
  if(action==="input"){const id=request.headers["x-reach-input"];if(desk.seen.has(id))return data(200,{status:"UNKNOWN"});desk.seen.add(id);const {epoch,input}=JSON.parse(body),status=await desk.input(epoch,input);if(input.type==="input_text"&&--desk.mute===0)return request.socket.destroy();return data(200,{status});}
  if(action==="take"){await pause(300);desk.owner="human";desk.epoch++;desk.held=true;return data(200,{status:"OK"});}
  if(action==="return"){desk.owner="ai";desk.epoch++;desk.held=false;return data(200,{status:"OK"});}
  if(action==="leave"){desk.left=true;return data(200,{status:"OK"});}
  send(404,"text/plain","");
 });
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 base=`http://127.0.0.1:${server.address().port}${PREFIX}/TOKEN`;
});
after(async()=>{
 clearInterval(desk?.moves);server?.closeAllConnections();server?.close();
 // A picture that is being made ends before its browser does.
 await desk?.making?.catch(()=>{});
 await browser?.close();
});

const shots=process.env.VIEWER_SHOTS;
const shot=async(page,name)=>{if(shots)await page.screenshot({path:`${shots}/${name}.png`});};

test("the person watches, takes control, writes and returns it, in one page",async()=>{
 const context=await browser.newContext({viewport:{width:1366,height:768}}),page=await context.newPage();
 const faults=[];
 page.on("pageerror",error=>faults.push(String(error)));
 page.on("console",message=>{if(message.type()==="error")faults.push(message.text());});
 await page.goto(base);
 const watching=await until(page,view=>view.state==="watching"&&view.link==="live");
 assert.deepEqual([watching.control,watching.buttons,watching.address],["AI working",["take","close"],"Finance desktop"]);
 const pictures=new Set(),seconds=Number(process.env.VIEWER_WATCH_S??3);
 for(const until=Date.now()+seconds*1000;Date.now()<until;){pictures.add(await page.evaluate(()=>document.getElementById("screen").src));await page.waitForTimeout(150);}
 assert.ok(pictures.size>=4*seconds/3,"the picture moves: "+pictures.size);
 assert.deepEqual([(await said(page)).state,(await said(page)).link],["watching","live"]);
 await shot(page,"rdp-01-watching");
 await page.mouse.click(500,300);await page.keyboard.type("no");
 assert.deepEqual([desk.inputs.length,desk.refused],[0,0]);
 // Control, in the same page.
 await page.click("#take");
 assert.ok(await until(page,view=>view.state==="taking",5000));
 const mine=await until(page,view=>view.state==="held");
 assert.deepEqual([mine.control,mine.buttons],["Your control",["more","return","close"]]);
 const box=await page.locator("#screen").boundingBox();
 const at=(x,y)=>[box.x+x*box.width/1600,box.y+y*box.height/900];
 await aimed(page);
 await page.mouse.click(...at(500,300));
 await page.keyboard.type("hello ");
 // An input method builds the syllable in the field; the desktop is given the differences.
 const ime=await context.newCDPSession(page);
 for(const text of ["ㅎ","하","한"])await ime.send("Input.imeSetComposition",{text,selectionStart:1,selectionEnd:1});
 await ime.send("Input.insertText",{text:"한"});
 for(const text of ["ㄱ","그","글"])await ime.send("Input.imeSetComposition",{text,selectionStart:1,selectionEnd:1});
 await ime.send("Input.insertText",{text:"글"});
 const typed=()=>desk.screen.evaluate(()=>document.querySelector("textarea").value);
 for(let i=0;i<60&&await typed()!=="hello 한글";i++)await pause(50);
 assert.equal(await typed(),"hello 한글",JSON.stringify([desk.inputs,desk.refused,desk.epoch,await said(page),await page.evaluate(()=>[document.getElementById("status").textContent,document.activeElement?.id])]));
 // A long text from the clipboard: every line of it, in order, no character cut and none twice.
 const line="\ud55c\ud83d\ude00e\u0301\u1112\u1161\u11ab\uac00".repeat(156),paste=[line,"",line,line,line,line,line,line,line].join("\n");
 const put=text=>page.evaluate(text=>{
  const clipboardData=new DataTransfer();
  clipboardData.setData("text/plain",text);
  document.dispatchEvent(new ClipboardEvent("paste",{clipboardData,cancelable:true}));
 },text);
 // A second one while the first is still on its way comes after it, and cuts nothing of it off.
 await put(paste);await put(" then this");
 const whole="hello \ud55c\uae00"+paste+" then this",length=Array.from(paste).length;
 for(let i=0;i<300&&await typed()!==whole;i++)await pause(50);
 assert.ok(await typed()===whole,"it arrived as it was");
 assert.equal(await page.locator("#status").textContent(),`All ${length} characters arrived.`);
 await put("a\nb");
 await page.waitForFunction(()=>document.getElementById("status").textContent==="All 3 characters arrived.");
 await page.waitForTimeout(500);
 await shot(page,"rdp-02-your-control");
 await page.click("#more");
 await shot(page,"rdp-03-more");
 await page.click("#more");
 // The last input has its answer before control goes, and none comes after it.
 desk.delay=250;
 await page.mouse.click(...at(500,300));
 await page.click("#return");
 assert.ok(await until(page,view=>view.state==="returning",5000));
 const back=await until(page,view=>view.state==="watching");
 assert.deepEqual([back.over,back.buttons],[null,["take","close"]]);
 desk.delay=0;
 const sent=desk.inputs.length;
 assert.deepEqual(desk.inputs.slice(-2).map(input=>input.action),["down","up"]);
 await page.keyboard.type("no");await page.mouse.click(600,300);
 await page.waitForTimeout(300);
 assert.deepEqual([desk.inputs.length,desk.refused],[sent,0]);
 // The line drops and comes back in the same page.
 await context.setOffline(true);
 assert.ok(await until(page,view=>view.link==="lost"));
 await shot(page,"rdp-04-reconnecting");
 await context.setOffline(false);
 assert.ok(await until(page,view=>view.link==="live"&&view.state==="watching"));
 // The desktop gets another size: the picture follows, and a click still lands where it is aimed.
 await desk.screen.setViewportSize({width:1280,height:1024});
 await page.waitForFunction(()=>{const it=document.getElementById("screen");return it.naturalWidth===1280&&it.naturalHeight===1024;});
 await page.click("#take");
 assert.ok(await until(page,view=>view.state==="held"));
 await aimed(page);
 const now=await page.locator("#screen").boundingBox();
 assert.ok(Math.abs(now.width/now.height-1280/1024)<0.02);
 await page.mouse.click(now.x+500*now.width/1280,now.y+300*now.height/1024);
 for(let i=0;i<60&&desk.inputs.length<sent+2;i++)await pause(50);
 const landed=desk.inputs.at(-1);
 assert.ok(Math.abs(landed.x-500)<=2&&Math.abs(landed.y-300)<=2,JSON.stringify(landed));
 await page.click("#return");
 assert.ok(await until(page,view=>view.state==="watching"));
 await desk.screen.setViewportSize({width:1600,height:900});
 assert.deepEqual(faults.filter(text=>!/ERR_INTERNET_DISCONNECTED|Failed to load/u.test(text)),[]);
 await context.close();
});

test("a long paste whose answer is lost says how much is certain, and the rest is not sent",async()=>{
 Object.assign(desk,{owner:"ai",held:false,ended:null,delay:0,left:false});
 const context=await browser.newContext({viewport:{width:1366,height:768}}),page=await context.newPage();
 await page.goto(base);
 await until(page,view=>view.state==="watching"&&view.link==="live");
 await page.click("#take");
 assert.ok(await until(page,view=>view.state==="held"));
 await aimed(page);
 const texts=()=>desk.inputs.filter(input=>input.type==="input_text").map(input=>input.text).join(""),had=texts().length;
 desk.mute=3;
 // The one that waits behind it is not sent, and what is known of the first stays on the page.
 await page.evaluate(()=>{for(const text of ["y".repeat(3000),"z".repeat(2000)]){
  const clipboardData=new DataTransfer();
  clipboardData.setData("text/plain",text);
  document.dispatchEvent(new ClipboardEvent("paste",{clipboardData,cancelable:true}));
 }});
 await page.waitForFunction(()=>/^1024 of 3000 characters arrived for certain/.test(document.getElementById("status").textContent));
 await page.waitForTimeout(500);
 assert.match(await page.locator("#status").textContent(),/^1024 of 3000 characters arrived for certain/);
 assert.equal(texts().length-had,3*512,"the third part, which the browser sent again by itself, is there once, and none came after it");
 await context.close();
});

test("dark, on a phone, by touch; and an end is told with its cause",async()=>{
 Object.assign(desk,{owner:"ai",held:false,ended:null,delay:0,left:false});
 const dark=await browser.newContext({viewport:{width:1366,height:768},colorScheme:"dark"}),wide=await dark.newPage();
 await wide.goto(base);
 await until(wide,view=>view.state==="watching"&&view.link==="live");
 await shot(wide,"rdp-05-dark");
 const context=await browser.newContext({viewport:{width:390,height:844},deviceScaleFactor:2,isMobile:true,hasTouch:true}),page=await context.newPage();
 await page.goto(base);
 assert.ok(await until(page,view=>view.state==="watching"&&view.link==="live"));
 const reach=await page.evaluate(()=>["take","close"].map(id=>{const box=document.getElementById(id).getBoundingClientRect();return box.height>=44&&box.width>=44&&box.right<=innerWidth;}));
 assert.deepEqual(reach,[true,true]);
 assert.equal(await page.locator("#input").isVisible(),false,"whoever watches is offered nothing to type into");
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 await shot(page,"rdp-06-phone");
 await page.tap("#take");
 assert.ok(await until(page,view=>view.state==="held"));
 const row=await page.evaluate(()=>["text","send","key-Enter","key-Escape"].map(id=>{const box=document.getElementById(id).getBoundingClientRect();return [Math.round(box.width),box.right<=innerWidth,Math.round(box.top)];}));
 assert.ok(row[0][0]>200&&row.every(([,inside])=>inside)&&row[2][2]===row[3][2]&&row[2][2]>row[0][2],JSON.stringify(row));
 const before=desk.inputs.length,box=await page.locator("#screen").boundingBox();
 await aimed(page);
 await page.touchscreen.tap(box.x+box.width/2,box.y+box.height/2);
 await page.waitForTimeout(300);
 assert.deepEqual(desk.inputs.slice(before).map(input=>input.action),["down","up"]);
 await shot(page,"rdp-07-phone-control");
 // Closing with control asks.
 await page.tap("#close");
 assert.ok(await page.locator("#leave").isVisible());
 await shot(page,"rdp-08-phone-leave");
 await page.tap("#leave-pause");
 assert.match((await until(page,view=>view.over)).over,/AI is paused/);
 assert.equal(desk.left,true);
 desk.ended="idle";
 assert.equal((await until(wide,view=>view.over)).over,"Session closed");
 await shot(wide,"rdp-09-ended");
 desk.ended=null;
 await dark.close();await context.close();
});

test("a browser and a desktop have the same page around the picture",async()=>{
 const shape=async html=>{
  const page=await browser.newPage();
  await page.setContent(html.replace(/<link[^>]*>|<script[^>]*><\/script>/gu,""));
  const found=await page.evaluate(()=>[...document.querySelectorAll("#bar button, #leave button, #notice [id], #control, #status, #screen, #capture")].map(element=>[element.id,element.tagName,["return","take","close","leave-return","leave-pause","leave-stay"].includes(element.id)?element.textContent.trim():""]));
  await page.close();
  return found;
 };
 assert.deepEqual(await shape(desktopHtml),await shape(liveHtml));
});
