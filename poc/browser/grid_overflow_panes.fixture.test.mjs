import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {extractRows} from "./page_extract.mjs";

import {grid} from "./grid_fixture_page.mjs";

async function read(html,options={}){
 const browser=await chromium.launch({headless:true,chromiumSandbox:true});
 try{
  const page=await browser.newPage({viewport:{width:800,height:400}});
  await page.setContent(html);
  return await extractRows(page,{table:0,cursor:0,limit:50,...options});
 }finally{await browser.close();}
}

test("a scrolling centre pane wider than its viewport and a pinned action pane are one row each, not two",{timeout:30000},async()=>{
 for(const rows of [1,2,5]){
  const result=await read(grid({rows}));
  assert.deepEqual(result.columns,["Alert","State","Host","Actions"],JSON.stringify(result.columns));
  assert.equal(result.rendered_rows,rows,JSON.stringify(result.rows));
  assert.equal(result.total_rows,rows);
  assert.deepEqual(result.rows.map(({cells})=>cells.slice(0,3)),Array.from({length:rows},(_,i)=>[`Alert ${i+1}`,`Open ${i+1}`,`Host ${i+1}`]));
 }
});

test("a pinned left pane, an overflowing centre and a pinned right pane are still one row each",{timeout:30000},async()=>{
 const result=await read(grid({rows:3,pinnedLeft:true}));
 assert.equal(result.rendered_rows,3,JSON.stringify(result.rows));
 assert.equal(result.total_rows,3);
 assert.deepEqual(result.columns,["Select","Alert","State","Host","Actions"]);
});

test("two genuinely different rows with the same visible values stay two rows",{timeout:30000},async()=>{
 const html=grid({rows:2}).replaceAll("Alert 2","Alert 1").replaceAll("Open 2","Open 1").replaceAll("Host 2","Host 1");
 const result=await read(html);
 assert.equal(result.rendered_rows,2,JSON.stringify(result.rows));
});
