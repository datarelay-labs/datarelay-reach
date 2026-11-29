import {test} from "node:test";
import assert from "node:assert/strict";
import {operation,createReadProof,buildDigest} from "./read_catalog.mjs";
test("catalog is fixed to two read-only operations",()=>{
  assert.deepEqual(operation("auth.status"),{id:"auth.status",path:"/auth/is_authenticated",method:"GET",requiresAuth:false});
  assert.equal(operation("user.current").requiresAuth,true);
  for(const id of ["user.delete","candidate.user.preferences","__proto__","constructor","https://other.example","/auth/getcurrentuser"])
    assert.throws(()=>operation(id));
  for(const input of [{path:"/other"},{method:"POST"},{headers:{}},{body:{}},null,[]])
    assert.throws(()=>operation("user.current",input));
  assert.match(buildDigest,/^[a-f0-9]{64}$/);
});
test("wrong browser origin fails before browser evaluation",async()=>{
  const p={url:()=>"https://other.example/",evaluate:()=>{throw Error("must not evaluate")}};
  const proof=createReadProof(p,"https://dp.example");
  await assert.rejects(proof.status(),/Wrong browser origin/);
  await assert.rejects(proof.verifyLoggedOutDenial(),/Wrong browser origin/);
  assert.throws(()=>proof.compare("password","x"));
});
