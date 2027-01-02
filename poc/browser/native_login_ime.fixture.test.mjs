// Real Chromium on BOTH sides, as in native_login_input: a synthetic product page (one account field, synthetic values
// only) and a second real browser acting as the person using the shipped viewer. This file covers what a person types
// with a Korean IME: syllables that commit and start the next syllable in the same keystroke, a composition that is
// interrupted by focus moving away, and typing again afterwards. Input must reach the product exactly once and in order.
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
<label>Account <input id="user" autocomplete="off" style="font-size:20px;width:360px;cursor:text"></label>
<script>user.focus();</script>`;

async function withViewer(body){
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
  const productContext=await browser.newContext({viewport:{width:1024,height:640}});
  const product=await productContext.newPage();
  await product.setContent(productHtml);
  const lease=channel.attach({page:product,owner:"owner-a",signal:controller.signal,returnControl:async()=>true});
  const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1280,height:1000},deviceScaleFactor:2});
  await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
  const view=await human.newPage();
  await view.goto(origin+"/native-login/"+lease.id+"/");
  await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
  await waitForSettledViewer(view,product);
  const remoteValue=()=>product.locator("#user").inputValue();
  const eventually=async(expected,label)=>{
   let last;
   for(let attempt=0;attempt<100;attempt++){last=await remoteValue();if(last===expected)return;await view.waitForTimeout(100);}
   assert.equal(last,expected,label);
  };
  const clickField=async()=>{
   const box=await product.locator("#user").boundingBox();
   const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {left:r.left,top:r.top,width:r.width,height:r.height};});
   const source=product.viewportSize();
   await view.mouse.click(shot.left+(box.x+box.width/2)*shot.width/source.width,shot.top+(box.y+box.height/2)*shot.height/source.height);
  };
  const ime=await human.newCDPSession(view);
  await clickField();
  await body({view,product,ime,eventually,clickField,remoteValue});
 }finally{
  controller.abort();
  await channel?.close();
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
 }
}

// What a Korean IME does while a word is typed: each syllable grows (ㅎ → 하 → 한); the next consonant commits the
// finished syllable and starts the next one in the same keystroke; the word is committed at the end.
const word=[["ㅎ","하","한"],["ㄱ","그","글"],["ㅇ","으","읔"]];
function steps(){
 const out=[];
 word.forEach((syllable,index)=>{
  syllable.forEach((text,step)=>{
   if(step===0&&index>0)out.push({commit:word[index-1].at(-1)});
   out.push({compose:text});
  });
 });
 out.push({commit:word.at(-1).at(-1)});
 return out;
}
const send=(ime,step)=>step.commit!==undefined
 ?ime.send("Input.insertText",{text:step.commit})
 :ime.send("Input.imeSetComposition",{text:step.compose,selectionStart:step.compose.length,selectionEnd:step.compose.length});

test("a Korean word typed without pauses reaches the product exactly once and in order",{timeout:90000},async()=>{
 await withViewer(async({ime,eventually,view})=>{
  await Promise.all(steps().map(step=>send(ime,step)));
  await eventually("한글읔","fast Korean word");
  await view.waitForTimeout(600);
  await eventually("한글읔","nothing is sent twice afterwards");
 });
});

test("a Korean word typed at a person's pace reaches the product exactly once and in order",{timeout:90000},async()=>{
 await withViewer(async({ime,eventually,view})=>{
  for(const step of steps()){await send(ime,step);await view.waitForTimeout(40);}
  await eventually("한글읔","Korean word at typing pace");
  await view.waitForTimeout(600);
  await eventually("한글읔","nothing is sent twice afterwards");
 });
});

test("typing still works after a composition was interrupted by focus moving away",{timeout:90000},async()=>{
 await withViewer(async({ime,eventually,view,clickField})=>{
  await ime.send("Input.imeSetComposition",{text:"ㅎ",selectionStart:1,selectionEnd:1});
  await view.evaluate(()=>document.getElementById("capture").blur());
  await view.waitForTimeout(300);
  await clickField();
  await view.keyboard.type("abc");
  await view.keyboard.press("Backspace");
  await view.keyboard.type("d");
  // Focus moving away commits what was being composed (as in a normal field), exactly once; typing then continues from there.
  await eventually("ㅎabd","an interrupted composition is committed once, then typing and Backspace continue");
  await view.waitForTimeout(500);
  await eventually("ㅎabd","nothing arrives late or twice");
 });
});

test("the syllable being composed is visible at the product while it is typed, and committing it leaves it exactly once",{timeout:90000},async()=>{
 await withViewer(async({ime,eventually,view})=>{
  const compose=text=>ime.send("Input.imeSetComposition",{text,selectionStart:text.length,selectionEnd:text.length});
  await compose("ㅎ");
  await eventually("ㅎ","first jamo is visible while composing");
  await compose("하");
  await eventually("하","syllable grows in place");
  await compose("한");
  await eventually("한","finished syllable is visible before it is committed");
  await ime.send("Input.insertText",{text:"한"});
  await eventually("한","commit leaves the syllable exactly once");
  await compose("ㄱ");
  await eventually("한ㄱ","next syllable starts after the committed one");
  await compose("");
  await eventually("한","a cancelled composition leaves nothing behind");
  await view.waitForTimeout(600);
  await eventually("한","nothing arrives late");
 });
});

// A real input method ends one syllable and starts the next inside a single keystroke: the viewer sees the end, the
// start and the first preview back to back, with no pause in between. The commit must still reach the product first.
test("a syllable committed and the next one started in the same keystroke arrive in order",{timeout:90000},async()=>{
 await withViewer(async({ime,eventually,view})=>{
  await ime.send("Input.imeSetComposition",{text:"한",selectionStart:1,selectionEnd:1});
  await eventually("한","syllable shown while composing");
  await view.evaluate(()=>{
   const field=document.getElementById("capture");
   field.dispatchEvent(new CompositionEvent("compositionend",{data:"한"}));
   field.dispatchEvent(new CompositionEvent("compositionstart",{data:""}));
   field.dispatchEvent(new CompositionEvent("compositionupdate",{data:"ㄱ"}));
  });
  await eventually("한ㄱ","the commit came first, then the next syllable's preview");
  await view.waitForTimeout(500);
  await eventually("한ㄱ","nothing arrives late or twice");
 });
});

// Input methods that compose Latin text (pinyin, romaji, virtual keyboards) commit characters that a keyboard also types.
// The commit must replace the preview at the product, never sit next to it.
test("a Latin commit replaces its preview at the product instead of doubling it",{timeout:90000},async()=>{
 await withViewer(async({ime,eventually,view})=>{
  await ime.send("Input.imeSetComposition",{text:"nihao",selectionStart:5,selectionEnd:5});
  await eventually("nihao","Latin preview is shown while composing");
  await ime.send("Input.insertText",{text:"nihao"});
  await eventually("nihao","the commit replaces the preview");
  await view.waitForTimeout(500);
  await eventually("nihao","nothing doubles afterwards");
 });
});

// Other writing systems go through the same two paths: text composed by an input method (Japanese, Chinese, Portuguese
// dead keys) and text that arrives already finished (punctuation, right-to-left, combining marks, characters outside
// the Basic Multilingual Plane). Each case runs after the previous one in the same field, so what an earlier case left
// behind would show up in a later one. Non-ASCII characters are written as escapes so no editor can alter them.
const compose=(ime,text)=>ime.send("Input.imeSetComposition",{text,selectionStart:text.length,selectionEnd:text.length});
const commit=(ime,text)=>ime.send("Input.insertText",{text});
const LANGUAGES=[
 // Japanese: kana grow, a conversion replaces the whole preview with other characters, Enter commits the conversion.
 {name:"Japanese conversion",steps:[{compose:"に",hold:1},{compose:"にほ",hold:1},{compose:"にほん",hold:1},{compose:"日本",hold:1},{commit:"日本"}],expect:"日本"},
 {name:"Japanese kana committed as typed",steps:[{compose:"ご",hold:1},{commit:"ご"}],expect:"ご"},
 // Chinese: pinyin is shown as Latin text, a candidate commits Chinese characters, punctuation commits with no composition.
 {name:"Chinese pinyin candidate",steps:[{compose:"n",hold:1},{compose:"ni",hold:1},{compose:"ni h",hold:1},{compose:"ni hao",hold:1},{commit:"你好"}],expect:"你好"},
 {name:"Chinese punctuation without a composition",steps:[{commit:"，"}],expect:"，"},
 {name:"Chinese phrase after a cancelled pinyin",steps:[{compose:"shi",hold:1},{compose:""},{compose:"shi jie",hold:1},{commit:"世界"}],expect:"世界"},
 // Portuguese: a dead key shows the accent alone, the vowel then commits the accented letter; a dead key plus space commits the accent.
 {name:"Portuguese acute accent",steps:[{compose:"´",hold:1},{commit:"á"}],expect:"á"},
 {name:"Portuguese tilde",steps:[{compose:"˜",hold:1},{commit:"ã"}],expect:"ã"},
 {name:"Portuguese cedilla and a bare accent",steps:[{compose:"´",hold:1},{commit:"ç"},{compose:"´",hold:1},{commit:"´"}],expect:"ç´"},
 // Already finished text: no composition at all.
 {name:"Arabic (right to left)",steps:[{commit:"سلام"}],expect:"سلام"},
 {name:"Thai with combining marks",steps:[{commit:"สวัสดี"}],expect:"สวัสดี"},
 {name:"Hindi with a conjunct",steps:[{commit:"नमस्ते"}],expect:"नमस्ते"},
 {name:"Characters outside the Basic Multilingual Plane",steps:[{compose:"𠮷",hold:1},{commit:"𠮷"},{commit:"😀"}],expect:"𠮷😀"},
 // A long unconverted Japanese clause: the preview follows it all the way, and the commit replaces it.
 {name:"A long Japanese composition",steps:[{compose:"あ".repeat(200),hold:1},{commit:"亜".repeat(200)}],expect:"亜".repeat(200)},
];
test("text typed in Japanese, Chinese, Portuguese and other writing systems reaches the product exactly once and in order",{timeout:180000},async()=>{
 await withViewer(async({ime,eventually,view,product})=>{
  let accumulated="";
  for(const language of LANGUAGES){
   let preview="";
   for(const step of language.steps){
    if(step.commit!==undefined){await commit(ime,step.commit);preview="";accumulated+=step.commit;}
    else{await compose(ime,step.compose);preview=step.compose;}
    if(step.hold)await eventually(accumulated+preview,language.name+": the preview is shown while it is composed");
   }
   await eventually(accumulated,language.name+": the committed text is there exactly once");
  }
  await view.waitForTimeout(600);
  await eventually(accumulated,"nothing arrives late or twice");
  // Ordinary typing still works around all of it.
  await view.keyboard.type("-7");
  await eventually(accumulated+"-7","plain typing continues after every composition");
 });
});
