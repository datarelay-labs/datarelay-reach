// Real Chromium on BOTH sides. The "product" is a real page with a sign-in form and a segmented verification-code
// form (synthetic values only); a second real browser acts as the human using the shipped viewer. The viewer must
// carry what a person actually does: click a field, type, paste, Backspace, Tab, Enter, non-Latin text, and a
// verification code that moves from box to box. Nothing here talks to a real DP.
import {waitForSettledViewer} from "./viewer_settle.mjs";
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Synthetic product sign-in</title>
<body style="font:20px sans-serif;margin:30px">
<form id="login" style="display:grid;gap:14px;width:420px">
 <label>Account <input id="user" autocomplete="off" style="font-size:20px;width:260px;cursor:text"></label>
 <label>Password <input id="pass" type="password" autocomplete="off" style="font-size:20px;width:260px"></label>
 <button id="go" style="font-size:20px">Sign in</button>
</form>
<form id="mfa" hidden style="margin-top:20px">
 <div id="boxes"></div>
 <button id="verify" type="submit" style="font-size:20px;margin-top:14px">Verify</button>
</form>
<script>
window.events=[];
const boxes=document.getElementById("boxes");
for(let i=0;i<6;i++){
 const box=document.createElement("input");box.className="otp";box.maxLength=1;box.autocomplete="off";
 box.style.cssText="font-size:24px;width:34px;margin-right:6px;text-align:center";
 box.addEventListener("input",()=>{if(box.value&&boxes.children[i+1])boxes.children[i+1].focus();});
 box.addEventListener("keydown",event=>{if(event.key==="Backspace"&&!box.value&&boxes.children[i-1])boxes.children[i-1].focus();});
 boxes.append(box);
}
document.getElementById("login").addEventListener("submit",event=>{
 event.preventDefault();
 window.events.push({kind:"login",user:user.value,pass:pass.value});
 document.getElementById("login").hidden=true;document.getElementById("mfa").hidden=false;boxes.children[0].focus();
});
document.getElementById("mfa").addEventListener("submit",event=>{
 event.preventDefault();
 window.events.push({kind:"mfa",code:[...boxes.children].map(box=>box.value).join("")});
});
user.focus();
</script>`;

test("a person can sign in and enter a verification code through the shipped viewer, in real Chromium",{timeout:90000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 let browser,channel;
 try{
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin="https://127.0.0.1:"+server.address().port;
  channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
  app.use("/native-login",channel.router);
  browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});

  // The product page, in its own browser context (what the Gateway's Playwright binding would hold).
  const productContext=await browser.newContext({viewport:{width:1024,height:640}});
  const product=await productContext.newPage();
  await product.setContent(productHtml);
  const lease=channel.attach({page:product,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});

  // The person's browser: real keyboard, real clipboard.
  const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1280,height:1000},deviceScaleFactor:2,
    permissions:["clipboard-read","clipboard-write"]});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  const consoleLines=[];
  view.on("console",message=>consoleLines.push(message.text()));
  await view.goto(origin+"/native-login/"+lease.id+"/");
  await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
  assert.equal(await view.evaluate(()=>devicePixelRatio),2);
  await waitForSettledViewer(view,product);

  // Click on the product's field as it appears in the viewer.
  const remotePoint=async selector=>{
   const box=await product.locator(selector).boundingBox();
   const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();
     return {left:r.left,top:r.top,width:r.width,height:r.height};});
   // Screencast may encode a smaller JPEG than the DP CSS viewport.
   const source=product.viewportSize();
   const x=shot.left+(box.x+box.width/2)*shot.width/source.width;
   const y=shot.top+(box.y+box.height/2)*shot.height/source.height;
   return {x,y};
  };
  const clickRemote=async selector=>{
   const {x,y}=await remotePoint(selector);
   await view.mouse.click(x,y);
  };
  const remoteValue=selector=>product.locator(selector).inputValue();
  const eventually=async(read,expected,label)=>{
   let last;
   for(let attempt=0;attempt<100;attempt++){last=await read();if(JSON.stringify(last)===JSON.stringify(expected))return;await view.waitForTimeout(100);}
   assert.deepEqual(last,expected,label);
  };

  // 1. Mouse focuses the account field; direct typing reaches it, one key at a time.
  await view.locator("#take").click();
  const accountPoint=await remotePoint("#user");
  await view.mouse.move(accountPoint.x,accountPoint.y);
  await view.waitForFunction(()=>document.querySelector("#screen")?.dataset.cursor==="text");
  assert.equal(await product.locator("#user").evaluate(node=>node.matches(":hover")),true);
  await clickRemote("#user");
  await view.keyboard.type("temporary");
  await view.keyboard.press("Control+a");
  await view.keyboard.type("alice@example.test");
  await eventually(()=>remoteValue("#user"),"alice@example.test","typed account");

  // 2. Non-Latin text (IME-style commit) arrives intact and exactly once.
  await view.keyboard.insertText("é한");
  await eventually(()=>remoteValue("#user"),"alice@example.testé한","non-Latin text");
  await view.keyboard.press("Backspace");await view.keyboard.press("Backspace");
  await eventually(()=>remoteValue("#user"),"alice@example.test","Backspace");

  // 2b. Real IME composition (Korean): the half-built syllable is shown at the product while it is typed; the commit leaves it once.
  const ime=await human.newCDPSession(view);
  await ime.send("Input.imeSetComposition",{text:"ㅎ",selectionStart:1,selectionEnd:1});
  await ime.send("Input.imeSetComposition",{text:"하",selectionStart:1,selectionEnd:1});
  await eventually(()=>remoteValue("#user"),"alice@example.test하","composition in progress is shown at the product, as with direct typing");
  await ime.send("Input.insertText",{text:"하"});
  await eventually(()=>remoteValue("#user"),"alice@example.test하","committed IME text");
  await view.keyboard.press("Backspace");
  await eventually(()=>remoteValue("#user"),"alice@example.test","Backspace after IME");

  // 3. Tab moves to the password field.
  await view.keyboard.press("Tab");
  await eventually(()=>product.evaluate(()=>document.activeElement?.id),"pass","Tab");

  // 4. Paste: a real clipboard paste, with the trailing newline a password manager may add.
  await view.evaluate(()=>navigator.clipboard.writeText("P@ss w0rd!\n"));
  await view.keyboard.press("Control+V");
  await eventually(()=>remoteValue("#pass"),"P@ss w0rd!","pasted password without its newline");

  // 5. Backspace corrects a typo, then typing continues.
  await view.keyboard.press("Backspace");await view.keyboard.press("Backspace");
  await view.keyboard.type("9?");
  await eventually(()=>remoteValue("#pass"),"P@ss w0r9?","corrected password");

  // 5b. Fast, mixed input keeps its order and loses nothing: typing, Backspace and typing again with no pauses,
  // then a long run typed and erased again.
  await view.keyboard.type("ab");await view.keyboard.press("Backspace");await view.keyboard.type("cd");
  await view.keyboard.press("Backspace");await view.keyboard.press("Backspace");await view.keyboard.type("Z");
  await eventually(()=>remoteValue("#pass"),"P@ss w0r9?aZ","fast mixed input in order");
  const long="0123456789".repeat(15);
  await view.keyboard.type(long);
  await eventually(()=>remoteValue("#pass"),"P@ss w0r9?aZ"+long,"long typed run");
  for(let i=0;i<long.length;i++)await view.keyboard.press("Backspace");
  await eventually(()=>remoteValue("#pass"),"P@ss w0r9?aZ","long run erased");
  await view.keyboard.press("Backspace");
  await view.keyboard.type("!");
  await eventually(()=>remoteValue("#pass"),"P@ss w0r9?a!","password ready");

  // 6. Enter submits the form.
  await view.keyboard.press("Enter");
  await eventually(()=>product.evaluate(()=>window.events.length),1,"sign-in submitted");
  assert.deepEqual(await product.evaluate(()=>window.events[0]),{kind:"login",user:"alice@example.test",pass:"P@ss w0r9?a!"});

  // 7. Verification code: digits move from box to box; Backspace fixes one; the mouse presses Verify.
  await eventually(()=>product.evaluate(()=>document.activeElement?.className),"otp","code box focused");
  await view.keyboard.type("1234");
  await view.keyboard.press("Backspace");
  await view.keyboard.type("567");
  await eventually(()=>product.evaluate(()=>[...document.querySelectorAll(".otp")].map(box=>box.value).join("")),"123567","verification code");
  const beforeResize=await view.locator("#stage").boundingBox();
  await view.setViewportSize({width:760,height:780});
  await view.evaluate(()=>{document.body.style.zoom="125%";});
  const afterResize=await view.locator("#stage").boundingBox();
  assert.ok(afterResize.width>0&&afterResize.width<beforeResize.width);
  assert.equal(await view.evaluate(()=>getComputedStyle(document.body).zoom),"1.25");
  // The window change makes the viewer adapt the page viewport and reconnect the picture. A click taken from the old
  // geometry is refused as stale and never replayed, so wait until the picture and the page viewport agree again.
  await waitForSettledViewer(view,product);
  await clickRemote("#verify");
  await eventually(()=>product.evaluate(()=>window.events.length),2,"code submitted");
  assert.deepEqual(await product.evaluate(()=>window.events[1]),{kind:"mfa",code:"123567"});

  // 8. A pasted code spreads over the boxes only if the product handles paste; here it must at least arrive as typed text.
  await eventually(()=>view.locator("#status").innerText(),"","no status text once the picture is back");
  assert.ok(!consoleLines.some(line=>/P@ss|alice@example/.test(line)),"credentials are never logged by the viewer");
 }finally{
  controller.abort();
  await channel?.close();
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
 }
});
