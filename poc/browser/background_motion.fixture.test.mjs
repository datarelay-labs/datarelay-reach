import test from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createOutcomeTracker} from "./outcome_tracker.mjs";

const page_=async(t,html)=>{
 const browser=await chromium.launch();
 t.after(()=>browser.close());
 const page=await browser.newPage();
 await page.setContent(html);
 const tracker=createOutcomeTracker(page);
 t.after(()=>tracker.dispose());
 return {page,tracker};
};
const clock=`<h2 id=clock>0</h2><p id=other></p><button id=go>Go</button><script>
 let n=0;setInterval(()=>{clock.textContent=String(++n);},100);
</script>`;

test("a page that moves by itself does not hold an action until its limit",async t=>{
 const {page,tracker}=await page_(t,clock);
 await tracker.begin();
 await page.waitForTimeout(600);
 const mark=await tracker.begin(),began=Date.now();
 await page.click("#go");
 const facts=await tracker.settle(mark);
 assert.ok(Date.now()-began<1800,`${Date.now()-began} ms`);
 assert.equal(facts.loading,false);
 assert.equal(facts.dom_changed,"unknown","only what moved anyway went on moving");
});

test("what the action itself changes is still seen and waited for",async t=>{
 const {page,tracker}=await page_(t,clock+`<script>go.onclick=()=>{
  let left=5;const timer=setInterval(()=>{other.textContent="step "+left;if(!--left)clearInterval(timer);},150);
 }</script>`);
 await tracker.begin();
 await page.waitForTimeout(600);
 const mark=await tracker.begin();
 await page.click("#go");
 const facts=await tracker.settle(mark);
 assert.equal(facts.dom_changed,true);
 assert.equal(await page.textContent("#other"),"step 1","settled after the last change");
});

test("a question about the page and not about an action counts all of its motion",async t=>{
 const {page,tracker}=await page_(t,clock);
 await tracker.begin();
 await page.waitForTimeout(600);
 await tracker.begin();
 await page.waitForTimeout(500);
 const asked=await tracker.readiness({since:-Infinity}),marked=await tracker.readiness({since:-Infinity,all:false});
 assert.ok(asked.activity.idle<200,`${asked.activity.idle}`);
 assert.ok(marked.activity.idle>=400,`${marked.activity.idle}`);
 assert.ok(asked.activity.count>marked.activity.count);
});

test("a place that only began to change after the dispatch is not background",async t=>{
 const {page,tracker}=await page_(t,`<h2 id=clock>0</h2><button id=go onclick="let n=0;setInterval(()=>{clock.textContent=String(++n);},100)">Go</button>`);
 await tracker.begin();
 await page.waitForTimeout(300);
 const mark=await tracker.begin();
 await page.click("#go");
 const facts=await tracker.settle(mark,{maxMs:1500});
 assert.equal(facts.dom_changed,true);
 assert.equal(facts.loading,true);
});
