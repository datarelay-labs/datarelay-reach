import {test} from "node:test";
import assert from "node:assert/strict";
import {settings,allowedRequest} from "./surface_probe.mjs";

test("approved HTTPS origin and canonical pin",()=>{
  const p="sha256//"+"A".repeat(43)+"=";
  assert.deepEqual(settings("https://dp.example:8443/",p),{origin:"https://dp.example:8443",pin:p.slice(8)});
  assert.equal(settings("https://dp.example").pin,"");
  for (const t of ["http://dp.example","https://x:y@dp.example","https://dp.example/login","https://dp.example/?x=1","https://dp.example/#x"])
    assert.throws(()=>settings(t));
  for (const p of ["bad","sha256//abc","sha256//"+"A".repeat(43)+"=;extra"])
    assert.throws(()=>settings("https://dp.example",p));
});

test("only same-origin read-only HTTP requests permitted",()=>{
  const o="https://dp.example:8443";
  assert.equal(allowedRequest(o,o+"/","GET","document"),true);
  assert.equal(allowedRequest(o,o+"/assets/app.js","GET","script"),true);
  for (const [u,m,t] of [[o+"/local/login/callback","POST","xhr"],[o+"/api/alerts","DELETE","fetch"],
    ["https://other.example/","GET","document"],["http://dp.example:8443/","GET","document"],
    ["https://dp.example/","GET","document"],["wss://dp.example:8443/","GET","websocket"]])
    assert.equal(allowedRequest(o,u,m,t),false);
});
