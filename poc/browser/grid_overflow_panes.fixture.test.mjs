import {test} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {extractRows} from "./page_extract.mjs";

// P1-03 / C-06 (ChatGPT E2E, 2026-12-13): a grid whose scrolling centre pane is wider than its viewport, with a pinned
// action pane beside it, returned every data row twice: once with its data and once as an actions-only row, so five alerts
// were reported as ten. The centre row's box extends under the pinned pane, so the two panes were not recognised as
// side by side. Panes are told apart by what each pane shows, not by how far its content overflows.
const grid=({rows,pinnedLeft=false})=>{
 const header=(cols,pane)=>`<div role="row" aria-rowindex="1" class="r h ${pane}">${cols}</div>`;
 const center=Array.from({length:rows},(_,i)=>`<div role="row" aria-rowindex="${i+2}" class="r c">`+
  `<div role="gridcell" aria-colindex="${pinnedLeft?2:1}" style="width:300px">Alert ${i+1}</div>`+
  `<div role="gridcell" aria-colindex="${pinnedLeft?3:2}" style="width:300px">Open ${i+1}</div>`+
  `<div role="gridcell" aria-colindex="${pinnedLeft?4:3}" style="width:300px">Host ${i+1}</div></div>`).join("");
 const right=Array.from({length:rows},(_,i)=>`<div role="row" aria-rowindex="${i+2}" class="r p"><div role="gridcell" aria-colindex="${pinnedLeft?5:4}"><button>Menu</button></div></div>`).join("");
 const left=pinnedLeft?`<div class="pane l">${header(`<div role="columnheader" aria-colindex="1">Select</div>`,"l")}`+
  Array.from({length:rows},(_,i)=>`<div role="row" aria-rowindex="${i+2}" class="r l"><div role="gridcell" aria-colindex="1"><input type="checkbox"></div></div>`).join("")+`</div>`:"";
 return `<style>
  body{margin:0}.g{position:relative;width:700px;height:300px;overflow:hidden}
  .pane{position:absolute;top:0}.l{left:0;width:60px}.v{position:absolute;top:0;left:${pinnedLeft?60:0}px;width:${pinnedLeft?480:540}px;overflow:hidden}
  .wide{width:900px}.p{width:160px}.r{display:flex;height:30px;box-sizing:border-box}.pane.p{left:540px;width:160px}
 </style>
 <div role="treegrid" aria-rowcount="${rows+1}" class="g">${left}
  <div class="v"><div class="wide">${header(`<div role="columnheader" aria-colindex="${pinnedLeft?2:1}" style="width:300px">Alert</div><div role="columnheader" aria-colindex="${pinnedLeft?3:2}" style="width:300px">State</div><div role="columnheader" aria-colindex="${pinnedLeft?4:3}" style="width:300px">Host</div>`,"c")}${center}</div></div>
  <div class="pane p">${header(`<div role="columnheader" aria-colindex="${pinnedLeft?5:4}">Actions</div>`,"p")}${right}</div></div>`;
};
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
