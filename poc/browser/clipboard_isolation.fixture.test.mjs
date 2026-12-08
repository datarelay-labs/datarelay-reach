// Clipboard isolation (owner decision O-10). Ordinary copy, cut and paste chords are allowed because each browser binding
// owns its own Chromium process and Chromium keeps one clipboard per process. These tests prove both halves with real
// Chromium: a copy inside one binding pastes inside that binding, and never reaches another binding. The topology guard
// fails if a binding could ever share a browser process (attach to a running browser, or reuse a process for a second
// context), because that is the only way the clipboard could cross users.
import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {chromium} from "playwright";

const page_html=`<!doctype html><meta charset="utf-8"><textarea id="t" style="width:300px;height:80px"></textarea>`;
const launch=async()=>{
  // The same launch call the binding uses for a persistent profile: its own process and its own profile directory.
  const profile=mkdtempSync(join(tmpdir(),"isoc-clipboard-"));
  const context=await chromium.launchPersistentContext(profile,{headless:true,chromiumSandbox:true,serviceWorkers:"block",
    handleSIGINT:false,handleSIGTERM:false,handleSIGHUP:false});
  const page=context.pages()[0]??await context.newPage();
  await page.setContent(page_html);
  return {context,page,profile};
};
const value=page=>page.locator("#t").inputValue();
const chord=(page,key)=>page.keyboard.press("ControlOrMeta+"+key);

test("copy and cut paste inside one binding",{timeout:30000},async()=>{
  const a=await launch();
  try{
    await a.page.locator("#t").fill("alpha-copy");
    await a.page.locator("#t").focus();
    await chord(a.page,"a");await chord(a.page,"c");
    await a.page.locator("#t").fill("");
    await chord(a.page,"v");
    assert.equal(await value(a.page),"alpha-copy","copy then paste inside the same binding");
    await chord(a.page,"a");await chord(a.page,"x");
    assert.equal(await value(a.page),"","cut removes the text");
    await chord(a.page,"v");
    assert.equal(await value(a.page),"alpha-copy","paste after cut restores the cut text");
  }finally{await a.context.close();rmSync(a.profile,{recursive:true,force:true});}
});

test("a copy in one binding is never pasted into another binding",{timeout:60000},async()=>{
  const a=await launch(),b=await launch();
  try{
    await a.page.locator("#t").fill("SECRET-FROM-A");
    await a.page.locator("#t").focus();
    await chord(a.page,"a");await chord(a.page,"c");
    await b.page.locator("#t").focus();
    await chord(b.page,"v");
    assert.equal(await value(b.page),"","the second binding pastes nothing from the first binding");
    // The second binding keeps its own clipboard, independent of the first.
    await b.page.locator("#t").fill("beta-only");
    await chord(b.page,"a");await chord(b.page,"c");
    await a.page.locator("#t").fill("");
    await chord(a.page,"v");
    assert.equal(await value(a.page),"SECRET-FROM-A","the first binding still pastes its own copy");
    await b.page.locator("#t").fill("");
    await chord(b.page,"v");
    assert.equal(await value(b.page),"beta-only","the second binding pastes its own copy");
  }finally{
    await a.context.close();await b.context.close();
    rmSync(a.profile,{recursive:true,force:true});rmSync(b.profile,{recursive:true,force:true});
  }
});

test("every binding starts its own browser process and never attaches to or reuses one",()=>{
  const source=readFileSync(new URL("./browser_binding.mjs",import.meta.url),"utf8");
  // A shared process is the only way the clipboard could cross users.
  assert.doesNotMatch(source,/connectOverCDP|chromium\.connect\(|launchServer/u,"no attaching to an existing browser");
  const launches=[...source.matchAll(/chromium\.(launchPersistentContext|launch)\(/gu)];
  assert.equal(launches.length,2,"exactly the persistent and the public launch");
  // newContext is only used on the browser that this same binding has just launched.
  const contexts=[...source.matchAll(/\.newContext\(/gu)];
  assert.equal(contexts.length,1,"one context per launched public browser");
  assert.match(source,/browser=await chromium\.launch\(launchOptions\);\s*context=await browser\.newContext\(/u);
});
