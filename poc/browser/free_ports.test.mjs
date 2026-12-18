// Fixtures reserve several ports and bind them later. Handing out ports one at a time (open, read, close, repeat) lets the
// operating system give the same port to two of the requests: about 5 in 3000 batches of five did so when measured, which
// is the intermittent EADDRINUSE seen in CI. Ports of one batch are held open together, so they are always distinct.
import {test} from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:net";
import {freePorts} from "./free_ports.mjs";

test("every port of one batch is distinct, across many batches", async()=>{
 for(let batch=0;batch<4000;batch++){
  const ports=await freePorts(5);
  assert.equal(new Set(ports).size,5,"batch "+batch+" repeated a port: "+ports.join(","));
 }
});

test("a reserved port is released before it is returned and can be bound at once",async()=>{
 const [port]=await freePorts(1);
 const server=createServer();
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
 await new Promise(resolve=>server.close(resolve));
});

test("invalid counts are refused",async()=>{
 await assert.rejects(freePorts(0),/count/);
 await assert.rejects(freePorts(65),/count/);
 await assert.rejects(freePorts("2"),/count/);
});
