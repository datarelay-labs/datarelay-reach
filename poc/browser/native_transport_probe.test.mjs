import assert from "node:assert/strict";
import {test} from "node:test";
import {classifyRun,summarizeRuns,upstreamEvidence} from "./native_transport_probe.mjs";

test("probe classifies observed 5xx separately even if the login input appears",()=>{
 assert.equal(classifyRun({input_ms:0,upstream:[]}),"PASS");
 assert.equal(classifyRun({input_ms:null,upstream:[]}),"FAIL_OTHER");
 assert.equal(classifyRun({input_ms:500,upstream:[{status:522}]}),"UPSTREAM_5XX");
});

test("probe retains only the resource path and Cloudflare response evidence",()=>{
 assert.deepEqual(upstreamEvidence(522,"https://example.test/chunk.js?token=secret#hash",{
   "CF-Ray":"abc123-KIX","set-cookie":"private"
 }),{status:522,path:"/chunk.js",cf_ray:"abc123-KIX",colo:"KIX"});
 assert.deepEqual(upstreamEvidence(503,"https://example.test/",{"cf-ray":"arbitrary header text"}),
   {status:503,path:"/",cf_ray:null,colo:null});
});

test("probe aggregates only successful input timings and counts all observed connections",()=>{
 assert.deepEqual(summarizeRuns([
   {result:"PASS",input_ms:700,connections:3},{result:"PASS",input_ms:500,connections:1},
   {result:"UPSTREAM_5XX",input_ms:100,connections:8},{result:"FAIL_OTHER",input_ms:null,connections:0}
 ]),{counts:{PASS:2,UPSTREAM_5XX:1,FAIL_OTHER:1},
   pass_input_ms:{median:600,min:500,max:700},median_connections:2});
 assert.deepEqual(summarizeRuns([]),{counts:{PASS:0,UPSTREAM_5XX:0,FAIL_OTHER:0},
   pass_input_ms:{median:null,min:null,max:null},median_connections:null});
});
