import {test} from "node:test";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";
import {loginScript} from "./native_login_view.mjs";

function viewer(){
 const nodes=new Map(),requests=[];
 const element=id=>{
   if(!nodes.has(id))nodes.set(id,{dataset:{},events:{},value:"",removeAttribute(){},addEventListener(name,fn){this.events[name]=fn;}});
   return nodes.get(id);
 };
 const context={document:{getElementById:element},window:{addEventListener(){}},setTimeout,clearTimeout,AbortController,
   fetch:async(path,options)=>{requests.push([path,options?.body]);return {ok:path!=="input",status:path==="input"?503:204};}};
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
