import {test} from "node:test";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";
import {loginHtml,genericLoginHtml,loginScript,loginScriptFor} from "./native_login_view.mjs";

function viewer(inputStatus=503){
 const nodes=new Map(),requests=[];
 const element=id=>{
   if(!nodes.has(id))nodes.set(id,{dataset:{},events:{},value:"",removeAttribute(){},addEventListener(name,fn){this.events[name]=fn;}});
   return nodes.get(id);
 };
 const context={document:{getElementById:element},window:{addEventListener(){}},setTimeout,clearTimeout,AbortController,
   fetch:async(path,options)=>{requests.push([path,options?.body]);return {ok:path!=="input",status:path==="input"?inputStatus:204};}};
 runInNewContext(loginScript.replace(/void connect\(\);\nvoid checkReadiness\(\);/u,""),context);
 return {element,requests,returnControl:element("return").events.click};
}

test("previously refused input requires an explicit decision before hand-back",async()=>{
 const {element,requests,returnControl}=viewer();
 element("capture").value="fixture";
 element("capture").events.input({});
 await new Promise(setImmediate);
 await returnControl();
 assert.deepEqual(requests.map(([path])=>path),["input"]);
 assert.equal(element("return").textContent,"Return control without that input");
 await returnControl();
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
 assert.equal(element("return").textContent,"Return control without that input");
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
 assert.notEqual(element("return").textContent,"Return control without that input");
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
  const context = {document: {getElementById: element}, window: {addEventListener() {}}, setTimeout, clearTimeout, AbortController,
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
  assert.match(html,/<span id="brand-name">DataRelay Reach<\/span>/);
  assert.match(html,/aria-label="DataRelay Reach logo"/);
  assert.doesNotMatch(html,/ISOC MCP/);
 }
 assert.match(loginHtml,/Stellar Cyber sign-in/);
 assert.match(genericLoginHtml,/Web application sign-in/);
});
