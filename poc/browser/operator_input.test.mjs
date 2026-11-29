import {test} from "node:test";
import assert from "node:assert/strict";
import {askUiIdentifier} from "./operator_input.mjs";
function fixture(answers) {
 const messages=[];
 return {ui:{question:async()=>{assert.ok(answers.length);return answers.shift()}},messages,tell:m=>messages.push(m)};
}
test("single username accepted without field selector",async()=>{
 const f=fixture(["admin"]);assert.equal(await askUiIdentifier(f.ui,f.tell),"admin");assert.equal(f.messages.length,0);
});
test("combined slash-separated input rejected and reprompted",async()=>{
 const f=fixture(["admin/example@example.invalid/admin","admin"]);assert.equal(await askUiIdentifier(f.ui,f.tell),"admin");assert.equal(f.messages.length,1);
});
test("single email accepted",async()=>{
 const f=fixture(["user@example.invalid"]);assert.equal(await askUiIdentifier(f.ui,f.tell),"user@example.invalid");
});
test("blank or three malformed entries skip instead of aborting",async()=>{
 for(const answers of [[""],["a/b","a/b","a/b"]]){
  const f=fixture(answers);assert.equal(await askUiIdentifier(f.ui,f.tell),null);
 }
});
