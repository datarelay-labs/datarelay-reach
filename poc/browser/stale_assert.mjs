import assert from "node:assert/strict";

// A stale reference answers with the cause. Tests pin the exact cause; STALE_RECORD=1 prints the observed one instead
// (used once to fill in the expectations of older tests that predate the reason).
export function assertStale(actual,reason,message){
  if(process.env.STALE_RECORD==="1"){
    const site=new Error().stack.split("\n").find((line,index)=>index>1&&line.includes(".test.mjs"))??"";
    console.log("STALE_SITE",site.trim().replace(/^.*\/(\w+\.test\.mjs:\d+):\d+\)?$/u,"$1"),actual?.status,actual?.data?.reason??"none");
    return;
  }
  assert.deepEqual(actual,{status:"STALE_REFERENCE",data:{reason}},message);
}
