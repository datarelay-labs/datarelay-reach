import {test} from "node:test";
import assert from "node:assert/strict";
import {createPlaywrightController} from "./playwright_controller.mjs";

test("the Playwright controller requires trusted owner admission bound to one enrollment request",async()=>{
 const resource="https://fixture.invalid/mcp";
 let allowed=false,ready=false,admissions=0;
 const abort=new AbortController();
 const request={request_id:"fixture-request",resource,signal:abort.signal};
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:30000,
   authorizeOwner:async()=>null,publishLogin:async()=>false,ownerChannelReady:async()=>ready,
   admit:async()=>{admissions++;return allowed?{origin:"https://dp-fixture.invalid",
     pin:"sha256//"+Buffer.alloc(32).toString("base64"),owner:"owner-fixture",account:"synthetic"}:null;}});
 assert.equal(await controller.ready({}),false);
 ready=true;
 assert.equal(await controller.ready({}),true);
 assert.equal(await controller.approve({...request,resource:"https://other.invalid/mcp"}),false);
 assert.equal(admissions,0);
 assert.equal(await controller.approve(request),false);
 await assert.rejects(controller.prepareNativeBinding(request,()=>{}),/admission unavailable/);
 allowed=true;
 assert.equal(await controller.approve(request),true);
 await assert.rejects(controller.prepareNativeBinding({...request},()=>{}),/admission unavailable/);
 abort.abort();
 await assert.rejects(controller.prepareNativeBinding(request,()=>{}),/admission unavailable/);
 await controller.close();
 assert.equal(await controller.ready({}),false);
 assert.equal(await controller.approve(request),false);
});
