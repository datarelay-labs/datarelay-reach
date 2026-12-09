import assert from "node:assert/strict";
import {test} from "node:test";
import {annotateTools,toolAnnotations} from "./tool_annotations.mjs";

const READ_ONLY=["artifact_fetch","artifact_list","artifact_view","auth_status","browser_count_events","browser_inspect_object","browser_inspect_ref","browser_observe","browser_post_install_audit","browser_preview","browser_preview_query","browser_ready","browser_search_events","browser_snapshot","browser_wait","describe_operation","search_operations","site_list"];
const DESTRUCTIVE=["authenticate","browser_act_point","browser_act_ref","browser_batch","browser_click","browser_keypress","execute_operation","logout","site_close","site_login","site_remove","site_update"];

test("only tools that change nothing are marked read-only, and tools that act or end sessions are never marked so",()=>{
 const names=Object.keys(toolAnnotations).sort();
 assert.deepEqual(names.filter(name=>toolAnnotations[name].readOnlyHint===true),[...READ_ONLY].sort());
 for(const name of DESTRUCTIVE){
  assert.equal(toolAnnotations[name].readOnlyHint,false,name);
  assert.equal(toolAnnotations[name].destructiveHint,true,name+" can change or end the user's real session");
 }
 for(const name of names)assert.equal(typeof toolAnnotations[name].title,"string",name+" has a human title");
});

test("a read-only tool never also claims to be destructive, and every tool states all four hints explicitly",()=>{
 for(const [name,a] of Object.entries(toolAnnotations)){
  for(const hint of ["readOnlyHint","destructiveHint","idempotentHint","openWorldHint"])
   assert.equal(typeof a[hint],"boolean",name+"."+hint);
  if(a.readOnlyHint)assert.equal(a.destructiveHint,false,name);
 }
 assert.equal(toolAnnotations.browser_navigate.readOnlyHint,false,"opening a page can trigger server-side effects");
 assert.equal(toolAnnotations.browser_capture.readOnlyHint,false,"a capture stores an artifact");
 assert.equal(toolAnnotations.file_put.readOnlyHint,false);
 assert.equal(toolAnnotations.browser_navigate.openWorldHint,true);
 assert.equal(toolAnnotations.site_list.openWorldHint,false);
});

test("annotateTools adds annotations by name, keeps everything else, and leaves an unknown tool unannotated",()=>{
 const tools=[{name:"site_list",description:"d",inputSchema:{type:"object"}},{name:"future_tool",description:"x",inputSchema:{type:"object"}}];
 const out=annotateTools(tools);
 assert.deepEqual(out[0].annotations,toolAnnotations.site_list);
 assert.equal(out[0].description,"d");
 assert.equal(out[1].annotations,undefined,"an unclassified tool keeps the protocol default (not read-only, may be destructive)");
 assert.equal(tools[0].annotations,undefined,"the input is not mutated");
});
