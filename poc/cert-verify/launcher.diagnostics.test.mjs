import assert from "node:assert/strict";
import {test} from "node:test";
import {diagnosticLogger} from "./launcher.mjs";

const shapes={
 fill_rich_mismatch:{lines_read:2,lines_asked:1,blank_lines_read:1,blank_lines_asked:0,leading_blank:false,
  trailing_blank:true,hidden_nodes:1,zero_width:2,nbsp:0,text_content_length_delta:-1,lines_length_delta:1,
  first_diff_line:1,first_diff_kind:"extra",child_blocks:2,br_count:1},
 settle_ceiling_pending:{total:1,document:0,xhr:0,fetch:1,script:0,stylesheet:0,image:0,font:0,other:0,
  age_lt_1s:0,age_1_5s:1,age_5_15s:0,same_origin:1,cross_origin:0,started_after_dispatch:1,
  started_before_dispatch:0,ceiling_ms:3000,page_quiet_ms:-1}
};

for(const [kind,shape] of Object.entries(shapes)){
 test(`journal allowlists exactly the ${kind} fields and checks their types`,()=>{
  const entries=[];
  const log=diagnosticLogger(line=>entries.push(JSON.parse(line)));
  log({kind,...shape,url:"private",selector:"private",text:"private",event:"unexpected"});
  assert.deepEqual(entries.shift(),{event:kind,...shape});
  log({kind,...Object.fromEntries(Object.entries(shape).map(([key,value])=>[key,String(value)])),
   first_diff_kind:"private",text:"private"});
  assert.deepEqual(entries.shift(),{event:kind});
  log({kind,...Object.fromEntries(Object.keys(shape).map(key=>[key,1.5]))});
  assert.deepEqual(entries.shift(),{event:kind});
  assert.deepEqual(entries,[]);
 });
}

test("journal allowlists isolation_denied to fixed cause and stage words and small counts",()=>{
 const entries=[];
 const log=diagnosticLogger(line=>entries.push(JSON.parse(line)));
 const shape={cause:"scan_deadline",stage:"rescan",main:"loading",rounds:2,attempts:5,frames:3,ms:8001};
 log({kind:"isolation_denied",...shape,url:"private",text:"private",message:"private"});
 assert.deepEqual(entries.shift(),{event:"isolation_denied",...shape});
 log({kind:"isolation_denied",...shape,cause:"private text",stage:"elsewhere",main:"<script>"});
 assert.deepEqual(entries.shift(),{event:"isolation_denied",rounds:2,attempts:5,frames:3,ms:8001});
 log({kind:"isolation_denied",cause:"scan_error",stage:"scan",rounds:"2",attempts:1.5,frames:-1,ms:Number.NaN});
 assert.deepEqual(entries.shift(),{event:"isolation_denied",cause:"scan_error",stage:"scan"});
 assert.deepEqual(entries,[]);
});

test("journal accepts the navigation_pending cause and nothing outside the fixed vocabulary",()=>{
 const entries=[];
 const log=diagnosticLogger(line=>entries.push(JSON.parse(line)));
 log({kind:"isolation_denied",cause:"navigation_pending",stage:"scan",main:"unresponsive",rounds:0,attempts:1,frames:1,ms:8002});
 assert.deepEqual(entries.shift(),{event:"isolation_denied",cause:"navigation_pending",stage:"scan",main:"unresponsive",rounds:0,attempts:1,frames:1,ms:8002});
 log({kind:"isolation_denied",cause:"navigation pending"});
 assert.deepEqual(entries.shift(),{event:"isolation_denied"});
});
