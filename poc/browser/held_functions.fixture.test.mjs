import test from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright-core";
import {holdLargeFunctions} from "./held_functions.mjs";

const large=(0,eval)(`(async function readMuch(input){
 // ${"x".repeat(200_000)}
 globalThis.calls=(globalThis.calls??0)+1;
 if(input.fail)throw Error("refused "+input.name);
 if(input.leave){location.href=input.leave;await new Promise(()=>{});}
 return {name:input.name,at:location.pathname,calls:globalThis.calls,own:Object.keys(globalThis).filter(key=>key==="run").length};
})`);

test("a large function is put into a document once, survives a new document and is never run twice for one call",{timeout:60000},async()=>{
 const browser=await chromium.launch();
 try{
  const page=await (await browser.newContext()).newPage(),origin="https://held.test";
  let visits=0;
  await page.route(origin+"/**",route=>{visits++;return route.fulfill({contentType:"text/html",headers:{"content-security-policy":"default-src 'none'; script-src 'none'"},body:"<!doctype html><title>x</title>"});});
  await page.goto(origin+"/one");
  let placed=0;
  const evaluateHandle=page.evaluateHandle.bind(page);
  page.evaluateHandle=async(...args)=>{placed++;return evaluateHandle(...args);};
  assert.equal(holdLargeFunctions(holdLargeFunctions(page)),page);
  assert.deepEqual(await page.evaluate(large,{name:"a"}),{name:"a",at:"/one",calls:1,own:0});
  assert.deepEqual(await page.evaluate(large,{name:"b"}),{name:"b",at:"/one",calls:2,own:0});
  assert.equal(placed,1);
  assert.equal(await page.evaluate(value=>value+1,1),2,"a small one goes as before");
  // Whoever reads the failure knows the words of a page call, and these are the same.
  await assert.rejects(page.evaluate(large,{name:"c",fail:true}),/^Error: page\.evaluate: Error: refused c/u);
  // Two at once in a new document.
  await page.goto(origin+"/two");
  const both=await Promise.all([page.evaluate(large,{name:"d"}),page.evaluate(large,{name:"e"})]);
  assert.deepEqual(both.map(value=>value.at),["/two","/two"]);
  assert.equal(await page.evaluate(()=>globalThis.calls),2);
  // The document goes away under the call: that is told, and the call is not made again in the new one.
  const before=visits;
  await assert.rejects(page.evaluate(large,{name:"f",leave:origin+"/three"}),/context was destroyed|navigation|closed/iu);
  await page.waitForURL(origin+"/three");
  assert.equal(visits,before+1);
  assert.equal(await page.evaluate(()=>globalThis.calls),undefined);
  assert.equal((await page.evaluate(large,{name:"g"})).at,"/three");
 }finally{await browser.close();}
});
