// Real Chromium regression for the owner console: the __Host- Secure HttpOnly
// SameSite=Strict session set by the sign-in form must survive the form POST
// redirect, the meta-refresh listing, and the link navigation to the human login
// viewer. Unit tests set cookies by hand and cannot show that. Synthetic loopback only.
import {test} from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import {chromium} from "playwright";
import express from "../mcp/node_modules/express/index.js";
import {createNativeHumanChannel} from "../mcp/native_human_channel.mjs";
import {createOwnerChannel} from "../mcp/owner_channel.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const png=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l2QAAAAASUVORK5CYII=","base64");
const secret="console-owner-secret-0123456789-abcdef";

test("real Chromium signs in to the owner console, sees the pending login and opens the viewer",{timeout:40000},async()=>{
 const {key,cert,pin}=await createRelayCertificate();
 const app=express(),server=https.createServer({key,cert},app);
 const controller=new AbortController();
 let browser,human,owner;
 try{
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   const origin="https://127.0.0.1:"+server.address().port;
   owner=createOwnerChannel({origin,secret,loginTtlMs:60000,sessionTtlMs:60000,
     target:{origin:"https://dp.example.invalid",pin:"sha256//"+Buffer.alloc(32,3).toString("base64"),account:"console-test"}});
   human=createNativeHumanChannel({origin,authorizeOwner:owner.authorizeOwner});
   app.use("/native-login",owner.router,human.router);
   const page={viewportSize:()=>({width:640,height:480}),screenshot:async()=>png,
     mouse:{click:async()=>{},wheel:async()=>{}},keyboard:{press:async()=>{},insertText:async()=>{}}};
   const lease=human.attach({page,owner:"owner",signal:controller.signal,returnControl:async()=>true});
   browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server","--ignore-certificate-errors-spki-list="+pin]});
   const context=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
   const view=await context.newPage();

   // Without a session neither the console nor the viewer is available.
   const viewerUrl=origin+"/native-login/"+lease.id+"/";
   assert.equal((await view.goto(viewerUrl)).status(),404);
   await view.goto(origin+"/native-login/owner/");
   assert.equal(await view.locator("input[name=secret]").getAttribute("type"),"password");
   await view.locator("input[name=secret]").fill("wrong-secret");
   await Promise.all([view.waitForURL(origin+"/native-login/owner/session"),view.getByRole("button",{name:"Sign in"}).click()]);
   assert.equal(await view.evaluate(()=>document.body.innerText.trim()),"Forbidden");

   await view.goto(origin+"/native-login/owner/");
   await view.locator("input[name=secret]").fill(secret);
   await view.getByRole("button",{name:"Sign in"}).click();
   await view.getByRole("heading",{name:"Pending trusted logins"}).waitFor({timeout:10000});
   assert.equal(view.url(),origin+"/native-login/owner/");

   const cookies=await context.cookies(origin);
   const session=cookies.find(cookie=>cookie.name==="__Host-isoc_owner");
   assert.ok(session&&session.secure&&session.httpOnly&&session.sameSite==="Strict"&&session.path==="/");
   assert.equal(await view.evaluate(()=>document.cookie),"");

   // The Gateway publishes the one-time link; the listing's refresh shows it and the link opens the viewer.
   assert.equal(await owner.publishLogin({owner:"owner",url:viewerUrl,signal:controller.signal}),true);
   const link=view.getByRole("link",{name:"Open trusted login 1"});
   await link.waitFor({timeout:10000});
   await Promise.all([view.waitForURL(viewerUrl),link.click()]);
   await view.waitForFunction(()=>document.getElementById("screen")?.naturalWidth>0,null,{timeout:10000});
   assert.equal(await view.locator("#text").getAttribute("type"),"password");

   // Signing out removes admission: the same browser can no longer reach the viewer.
   await view.goto(origin+"/native-login/owner/");
   await view.getByRole("button",{name:"Sign out"}).click();
   await view.locator("input[name=secret]").waitFor({timeout:10000});
   assert.equal((await view.goto(viewerUrl)).status(),404);
 }finally{
   controller.abort();
   owner?.close();
   await human?.close();
   await browser?.close();
   await new Promise(resolve=>server.close(resolve));
 }
});
