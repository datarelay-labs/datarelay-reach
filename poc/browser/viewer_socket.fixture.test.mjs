// Real Chromium on both sides, with the viewer driver served over an owner-only Unix socket (A1-2c): the person's viewer works
// exactly as with an in-process lease, input and frames reach the product page, and a lost connection revokes the lease.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {mkdtemp,rm,stat} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";
import {createViewerDriverHost} from "./viewer_driver.mjs";
import {connectViewerDriver,serveViewerDriver} from "./viewer_socket.mjs";
import {waitForSettledViewer} from "./viewer_settle.mjs";

const productHtml=`<!doctype html><meta charset="utf-8"><title>Synthetic product</title>
<body style="font:20px sans-serif;margin:30px"><input id="user" autocomplete="off" style="font-size:20px;width:260px"><script>user.focus();</script>`;

async function rig(t){
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 const origin="https://127.0.0.1:"+server.address().port;
 const channel=createNativeHumanChannel({origin,authorizeOwner:async req=>/(?:^|; )owner=([^;]+)/.exec(req.headers.cookie??"")?.[1]});
 app.use("/native-login",channel.router);
 const browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
 const directory=await mkdtemp(join(tmpdir(),"viewer-socket-"));
 t.after(async()=>{await channel.close();await browser.close();await new Promise(resolve=>server.close(resolve));server.closeAllConnections?.();await rm(directory,{recursive:true,force:true});});
 const productContext=await browser.newContext({viewport:{width:1024,height:640}});
 const product=await productContext.newPage();
 await product.setContent(productHtml);
 const controller=new AbortController();
 const host=createViewerDriverHost();
 let returned=false;
 const path=join(directory,"viewer.sock");
 const served=await serveViewerDriver({path,attachDriver:({onEnded})=>host.attach({page:product,signal:controller.signal,returnControl:async()=>{returned=true;return true;},onEnded})});
 t.after(()=>served.close());
 const remote=await connectViewerDriver({path});
 const lease=channel.attach({driver:remote,owner:"owner-a"});
 const human=await browser.newContext({serviceWorkers:"block",viewport:{width:1280,height:1000}});
 await human.addCookies([{name:"owner",value:"owner-a",url:origin}]);
 const view=await human.newPage();
 return {origin,product,remote,lease,view,served,path,returned:()=>returned,host};
}

test("a person types into the product page through a viewer driver served over a Unix socket",{timeout:90000},async t=>{
 const {origin,product,lease,view,path,returned}=await rig(t);
 assert.equal((await stat(path)).mode&0o777,0o600,"the socket is owner-only");
 await view.goto(origin+"/native-login/"+lease.id+"/");
 await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
 await waitForSettledViewer(view,product);
 // The viewer sized the product page to the person's window and the picture matches it.
 assert.ok(product.viewportSize().width>=1024);
 const box=await product.locator("#user").boundingBox();
 const shot=await view.evaluate(()=>{const r=document.getElementById("screen").getBoundingClientRect();return {left:r.left,top:r.top,width:r.width,height:r.height};});
 const source=product.viewportSize();
 await view.mouse.click(shot.left+(box.x+box.width/2)*shot.width/source.width,shot.top+(box.y+box.height/2)*shot.height/source.height);
 await view.keyboard.type("alice@example.test");
 let value;
 for(let attempt=0;attempt<100;attempt++){value=await product.locator("#user").inputValue();if(value==="alice@example.test")break;await view.waitForTimeout(100);}
 assert.equal(value,"alice@example.test","typed text reached the product page through the socket");
 const answer=await view.evaluate(async id=>(await fetch("/native-login/"+id+"/return",{method:"POST"})).status,lease.id);
 assert.equal(answer,204,"return control verified in the worker side");
 assert.equal(returned(),true);
});

test("a lost Gateway connection ends the lease and gives the viewport back",{timeout:90000},async t=>{
 const {origin,product,lease,view,remote,host}=await rig(t);
 const before=product.viewportSize();
 await view.goto(origin+"/native-login/"+lease.id+"/");
 await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:15000});
 await waitForSettledViewer(view,product);
 assert.notDeepEqual(product.viewportSize(),before,"the person's window resized the product page");
 remote.disconnect();
 for(let attempt=0;attempt<100&&(host.activeCount()>0||product.viewportSize().width!==before.width);attempt++)await view.waitForTimeout(100);
 assert.equal(host.activeCount(),0,"the lease is gone on the worker side");
 assert.deepEqual(product.viewportSize(),before,"the AI's viewport is restored");
 assert.equal(remote.live(),false);
 assert.equal(await view.evaluate(async id=>(await fetch("/native-login/"+id+"/ready")).status,lease.id),404);
});
