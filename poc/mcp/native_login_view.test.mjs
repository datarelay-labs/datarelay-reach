import {readFileSync} from "node:fs";
import {test} from "node:test";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";
import {liveScript,loginHtml,genericLoginHtml,loginScript,loginScriptFor} from "./native_login_view.mjs";

function viewer(inputStatus=503,script=loginScript,signals=AbortSignal){
 const nodes=new Map(),requests=[];
 const element=id=>{
   if(!nodes.has(id))nodes.set(id,{dataset:{},getAttribute(){},setAttribute(){},events:{},value:"",removeAttribute(){},classList:{toggle(){}},focus(){},showModal(){this.open=true;},close(){this.open=false;},addEventListener(name,fn){this.events[name]=fn;}});
   return nodes.get(id);
 };
 const context={crypto:{randomUUID:()=>"fixture"},location:{host:"reach.example:8443",pathname:"/native-login/x/"},document:{getElementById:element,addEventListener(){}},window:{addEventListener(){}},setTimeout,clearTimeout,AbortController,AbortSignal:signals,
   fetch:async(path,options)=>{requests.push([path,options?.body]);if(path==="input" && typeof inputStatus==="function")return inputStatus(options);return {ok:path!=="input",status:path==="input"?inputStatus:204};}};
 runInNewContext(script.replace(/void connect\(\);\nvoid checkReadiness\(\);/u,""),context);
 return {element,requests,returnControl:element("return").events.click};
}

test("previously refused input requires an explicit decision before hand-back",async()=>{
 const {element,requests,returnControl}=viewer();
 element("capture").value="fixture";
 element("capture").events.input({});
 await new Promise(setImmediate);
 await returnControl();
 assert.deepEqual(requests.map(([path])=>path),["input"]);
 assert.equal(element("missing").open,true,"the person is asked, once and in words");
 assert.match(element("missing-text").textContent,/some text/);
 assert.doesNotMatch(element("missing-text").textContent,/fixture/,"never what was typed");
 element("missing-return").events.click();
 await new Promise(resolve=>setTimeout(resolve,50));
 assert.deepEqual(requests.map(([path])=>path),["input","return"]);
});

test("Return control flushes a pending text commit before handing back",async()=>{
 const {element,requests,returnControl}=viewer();
 element("capture").value="fixture";
 element("capture").events.compositionend();
 await returnControl();
 assert.deepEqual(requests.map(([path])=>path),["input"]);
});

test("new input cannot turn an outstanding loss confirmation into an ordinary return",async()=>{
 const {element,requests,returnControl}=viewer();
 element("capture").value="fixture";
 element("capture").events.input({});
 await new Promise(setImmediate);
 await returnControl();
 element("capture").value="replacement";
 element("capture").events.input({});
 assert.equal(element("missing").open,true);
 assert.deepEqual(requests.map(([path])=>path),["input","input"]);
 element("missing").open=false;
 await new Promise(resolve=>setTimeout(resolve,20));
 await returnControl();
 assert.equal(element("missing").open,true,"what was lost after the question is asked about anew");
 assert.deepEqual(requests.map(([path])=>path),["input","input"]);
});

test("a refused composition preview is not a lost keystroke, so it never blocks hand-back",async()=>{
 const {element,requests,returnControl}=viewer();
 const capture=element("capture");
 capture.events.compositionstart({});
 capture.events.compositionupdate({data:"\ud558"});
 capture.events.compositionend({data:""});
 await new Promise(resolve=>setTimeout(resolve,50));
 assert.deepEqual(requests.map(([,body])=>JSON.parse(body)),[{kind:"compose",text:"\ud558"},{kind:"compose",text:""}]);
 await returnControl();
 assert.deepEqual(requests.map(([path])=>path),["input","input","return"]);
 assert.notEqual(element("missing").open,true);
});

test("the commit is sent the moment a composition ends, ahead of the next syllable's preview, and only once",async()=>{
 const {element,requests}=viewer();
 const capture=element("capture");
 capture.events.compositionstart({});
 capture.events.compositionupdate({data:"한"});
 capture.value="한";
 capture.events.compositionend({data:"한"});
 capture.events.compositionstart({});
 capture.events.compositionupdate({data:"ㄱ"});
 capture.events.input({isComposing:true});
 await new Promise(resolve=>setTimeout(resolve,50));
 assert.deepEqual(requests.map(([,body])=>JSON.parse(body)),[
  {kind:"compose",text:"한"},{kind:"text",text:"한"},{kind:"compose",text:"ㄱ"}]);
 assert.equal(capture.value,"","the capture field is emptied when the composition ends");
});

test("a cancelled composition clears the preview at the product",async()=>{
 const {element,requests}=viewer();
 const capture=element("capture");
 capture.events.compositionstart({});
 capture.events.compositionupdate({data:"ㅎ"});
 capture.events.compositionend({data:""});
 await new Promise(resolve=>setTimeout(resolve,50));
 assert.deepEqual(requests.map(([,body])=>JSON.parse(body)),[{kind:"compose",text:"ㅎ"},{kind:"compose",text:""}]);
});

test("previews that pile up while the screen is busy are reduced to the latest one",async()=>{
 const {element,requests}=viewer();
 const capture=element("capture");
 capture.events.compositionstart({});
 for(const data of ["ㅎ","하","한"])capture.events.compositionupdate({data});
 await new Promise(resolve=>setTimeout(resolve,50));
 assert.deepEqual(requests.map(([,body])=>JSON.parse(body).text),["ㅎ","한"]);
});

test("a preview is tried once: retrying a superseded preview would only hold up the commit behind it",async()=>{
 const {element,requests}=viewer(409);
 const capture=element("capture");
 capture.events.compositionstart({});
 capture.events.compositionupdate({data:"하"});
 await new Promise(resolve=>setTimeout(resolve,500));
 assert.equal(requests.length,1);
});

test("a commit that never reached the product also clears the preview that was showing there",async()=>{
 const {element,requests}=viewer();
 const capture=element("capture");
 capture.events.compositionstart({});
 capture.events.compositionupdate({data:"하"});
 capture.events.compositionend({data:"하"});
 await new Promise(resolve=>setTimeout(resolve,100));
 assert.deepEqual(requests.map(([,body])=>JSON.parse(body)),[
  {kind:"compose",text:"하"},{kind:"text",text:"하"},{kind:"compose",text:""}]);
});

test("a commit that holds nothing the product accepts still takes the preview back out", async () => {
  const {element, requests} = viewer();
  const capture = element("capture");
  capture.events.compositionstart({});
  capture.events.compositionupdate({data: "하"});
  capture.events.compositionend({data: "\n"});
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.deepEqual(requests.map(([, body]) => JSON.parse(body)), [
    {kind: "compose", text: "하"}, {kind: "compose", text: ""}]);
});

test("a commit refused while the picture is being replaced also takes the preview back out", async () => {
  const nodes = new Map(), requests = [];
  const element = id => {
    if (!nodes.has(id)) nodes.set(id, {dataset: {}, events: {}, value: "", hidden: false, removeAttribute() {}, addEventListener(name, fn) { this.events[name] = fn; }});
    return nodes.get(id);
  };
  const context = {document: {getElementById: element, addEventListener() {}}, window: {addEventListener() {}}, setTimeout, clearTimeout, AbortController, AbortSignal, crypto: globalThis.crypto,
    fetch: async (path, options) => { requests.push([path, options?.body]); return {ok: path !== "input", status: path === "input" ? 503 : 204}; }};
  // The test needs to move the viewer between "a picture is acknowledged" and "none is" the way a stream reconnect does.
  const script = loginScriptFor(null, true).replace(/void connect\(\);\nvoid checkReadiness\(\);/u, "")
    .replace("let switching = false, acknowledgedStream = null, tabOptions = \"\";", "let switching = false, acknowledgedStream = \"s1\", tabOptions = \"\"; globalThis.setStream = value => { acknowledgedStream = value; };");
  runInNewContext(script, context);
  const capture = element("capture");
  capture.events.compositionstart({});
  capture.events.compositionupdate({data: "하"});
  context.setStream(null);
  capture.events.compositionend({data: "하"});
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.deepEqual(requests.map(([, body]) => JSON.parse(body)), [
    {kind: "compose", text: "하"}, {kind: "compose", text: ""}]);
});

test("a long composition (a Japanese or Chinese clause) is previewed up to the limit, and not beyond it", async () => {
  const {element, requests} = viewer();
  const capture = element("capture");
  capture.events.compositionstart({});
  capture.events.compositionupdate({data: "\u3042".repeat(512)});
  await new Promise(resolve => setTimeout(resolve, 30));
  capture.events.compositionupdate({data: "\u3042".repeat(513)});
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.deepEqual(requests.map(([, body]) => JSON.parse(body).text.length), [512]);
});

test("the Enter that ends an input-method composition is not also sent to the product as a key", async () => {
  const {element, requests} = viewer();
  const capture = element("capture");
  let prevented = 0;
  // Safari reports the key that ends a composition after compositionend, as keyCode 229 with isComposing already false.
  capture.events.keydown({key: "Enter", keyCode: 229, isComposing: false, preventDefault() { prevented++; }});
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.equal(requests.length, 0);
  assert.equal(prevented, 0);
  // A real Enter is still sent.
  capture.events.keydown({key: "Enter", keyCode: 13, isComposing: false, preventDefault() { prevented++; }});
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.deepEqual(requests.map(([, body]) => JSON.parse(body)), [{kind: "key", key: "Enter"}]);
});

test("native and generic login viewers expose the Reach product brand",()=>{
 for(const html of [loginHtml,genericLoginHtml]){
  assert.match(html,/<title>DataRelay Reach/);
  const source=readFileSync(new URL("../reach-core/portal-ui/assets/brand/reach-symbol.svg",import.meta.url),"utf8");
  const paths=value=>Array.from(value.matchAll(/<path d="([^"]+)"/gu),m=>m[1]);
  assert.ok(paths(source).length);
  for(const section of [html.split("</header>")[0],html.split('<section id="notice"')[1]])assert.deepEqual(paths(section),paths(source));
  assert.ok(html.includes('<link rel="icon" type="image/svg+xml" href="favicon.svg">'));
  assert.match(html,/aria-label="DataRelay Reach logo"/);
  assert.doesNotMatch(html,/ISOC MCP/);
 }
 assert.match(loginHtml,/Stellar Cyber sign-in/);
 assert.match(loginHtml,/<span id="brand-name">DataRelay Reach<\/span>/);
 assert.ok(genericLoginHtml.includes("<title>DataRelay Reach · Browser sign-in</title>"));
 assert.ok(genericLoginHtml.includes("<h1>DataRelay Reach · Browser sign-in</h1>"));
 assert.ok(genericLoginHtml.includes('<span id="readiness" role="status"><span id="ready-text">Waiting for the approved page to load.</span> <span id="guidance">Sign in below yourself, then press Return control. Never type a password or code into an AI chat.</span></span>'));
 assert.doesNotMatch(genericLoginHtml,/<p id="guidance"/);
 assert.doesNotMatch(loginHtml,/id="guidance"|id="ready-text"/);
 assert.doesNotMatch(loginScriptFor(null,true),/innerHTML/);
});

test("generic hand-back only confirms return and cancellation identifies the Reach host",async()=>{
 const script=loginScriptFor(null,true);
 const {element,returnControl}=viewer(204,script);
 await returnControl();
 assert.equal(element("notice-title").textContent,"Control returned");
 assert.equal(element("notice-text").textContent,"You can close this tab and go back to your AI chat.");
 assert.doesNotMatch(element("notice-title").textContent+element("notice-text").textContent,/signed in|success/i);
 assert.equal(element("address-warning").hidden,true);
 const cancelled=viewer(204,script).element;
 cancelled("cancel").events.click();
 assert.equal(cancelled("ending").open,true,"it is asked once what a cancelled sign-in means");
 assert.notEqual(cancelled("notice-title").textContent,"Sign-in cancelled");
 await cancelled("ending-cancel").events.click();
 assert.equal(cancelled("notice-title").textContent,"Sign-in cancelled");
 assert.equal(cancelled("address-warning").hidden,false);
 assert.equal(cancelled("address-warning").textContent,"Check in the address bar of your browser that this page is at your DataRelay Reach address (reach.example:8443). The logo alone does not prove that this page is real.");
});

test("live hand-back drains queued text in order and remembers refusals",async()=>{
 const script=liveScript.slice(0,liveScript.lastIndexOf("void connect();"))+'show("held"); acknowledgedStream="fixture";';
 const {element,requests,returnControl}=viewer(503,script);
 const type=text=>{element("capture").value=text;element("capture").events.input({});};
 type("first"); type("second");
 const returning=returnControl();
 type("late");
 await returning;
 assert.deepEqual(requests.map(([path,body])=>[path,JSON.parse(body).text]),[["input","first"],["input","second"]]);
 assert.equal(element("missing").open,true);
});

test("a timed out browser write drops dependent text and the next explicit return works",async()=>{
 const script=liveScript.slice(0,liveScript.lastIndexOf("void connect();"))+'show("held"); acknowledgedStream="fixture";';
 const pending=({signal})=>new Promise((_,reject)=>signal?.addEventListener("abort",()=>reject(signal.reason)));
 const {element,requests,returnControl}=viewer(pending,script,{timeout:ms=>AbortSignal.timeout(Math.min(ms,10))});
 for(const text of ["first","second"]){
  element("capture").value=text;
  element("capture").events.input({});
 }
 void returnControl();
 await new Promise(resolve=>setTimeout(resolve,100));
 assert.equal(element("missing").open,true);
 element("missing-return").events.click();
 await new Promise(resolve=>setTimeout(resolve,50));
 assert.deepEqual(requests.map(([path])=>path),["input","return"]);
});

test("a key whose answer is lost may have been taken: it is not called refused, and nothing goes on behind it",async()=>{
 const script=liveScript.slice(0,liveScript.lastIndexOf("void connect();"))+'show("held"); acknowledgedStream="fixture";';
 const {element,requests}=viewer(async()=>({ok:false,status:504}),script);
 for(const key of ["Backspace","Delete"])element("capture").events.keydown({key,keyCode:8,isComposing:false,preventDefault(){}});
 await new Promise(resolve=>setTimeout(resolve,50));
 assert.equal(requests.length,1);
 assert.match(element("status").textContent,/^Reach could not confirm your last input/u);
});

test("a long paste stops where a part of it did not arrive and says how much is there, and its lines stay lines",async()=>{
 const script=liveScript.slice(0,liveScript.lastIndexOf("void connect();"))+'show("held"); acknowledgedStream="fixture";';
 let sent=0;
 const {element,requests}=viewer(async()=>({ok:++sent!==3,status:sent===3?502:204}),script);
 const capture=element("capture"),text="\ud55c\ud83d\ude00e\u0301\u1112\u1161\u11ab\n".repeat(1250);
 capture.value=text.replaceAll("\n","\r\n");
 capture.events.input({});
 await new Promise(resolve=>setTimeout(resolve,100));
 const parts=requests.map(([,body])=>JSON.parse(body).text);
 assert.equal(parts.length,3,"nothing goes after the one that did not arrive");
 assert.ok(text.startsWith(parts.join("")));
 for(const part of parts)assert.match(part,/\n$/u,"a part ends with a whole character");
 assert.equal(element("status").textContent,"1024 of 10000 characters arrived for certain. Look at the picture before you go on.");
});
