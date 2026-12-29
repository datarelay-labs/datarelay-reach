import assert from "node:assert/strict";
import {test} from "node:test";
import {finish,latencyStats,repetitions} from "./bench_stats.mjs";

test("empty latency samples have no numeric summary",()=>{
  assert.deepEqual(latencyStats([]),{count:0,min:null,p50:null,p95:null,p99:null,max:null});
});

test("a benchmark of nothing and one with a failed step are no result",()=>{
  assert.equal(repetitions("5"),5);
  for(const nothing of ["0","-1","2.5","many",undefined])assert.throws(()=>repetitions(nothing),/whole number/u);
  assert.equal(finish([]),0);
  assert.equal(finish(["one click had no effect"]),1);
});

test("all ranks resolve to the single sample",()=>{
  assert.deepEqual(latencyStats([12]),{count:1,min:12,p50:12,p95:12,p99:12,max:12});
});

test("nearest-rank percentiles sort unsorted samples without changing the input",()=>{
  const samples=[20,...Array.from({length:19},(_,index)=>index+1)];
  assert.deepEqual(latencyStats(samples),{count:20,min:1,p50:10,p95:19,p99:20,max:20});
  assert.equal(samples[0],20);
});
