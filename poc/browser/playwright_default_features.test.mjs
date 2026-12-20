import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {readFile} from "node:fs/promises";
import http from "node:http";
import {test} from "node:test";
import {openNativeTunnelProxy} from "./native_tunnel_proxy.mjs";
import {playwrightDefaultDisabledFeatures} from "./playwright_default_features.mjs";

test("the native tunnel launch adds AcceptCHFrame without losing existing arguments",async t=>{
 const server=new EventEmitter();
 server.listen=(_port,_host,ready)=>ready();
 server.address=()=>({port:12345});
 server.close=done=>done();
 t.mock.method(http,"createServer",()=>server);
 const spki=Buffer.alloc(32,1).toString("base64");
 const pin="sha256//"+spki;
 for(const nativeCertificateException of [true,false]){
   const proxy=await openNativeTunnelProxy({origin:"https://fixture.test",pin,nativeCertificateException});
   try{
     assert.ok(Object.isFrozen(proxy.args));
     const prefix="--disable-features=";
     const switches=proxy.args.filter(arg=>arg.startsWith(prefix));
     assert.equal(switches.length,1);
     assert.deepEqual(switches[0].slice(prefix.length).split(","),[...playwrightDefaultDisabledFeatures,"AcceptCHFrame"]);
     assert.deepEqual(proxy.args.filter(arg=>!arg.startsWith(prefix)),[
       "--proxy-bypass-list=<-loopback>",
       "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
       ...(nativeCertificateException?["--ignore-certificate-errors-spki-list="+spki]:[])
     ]);
   }finally{await proxy.close();}
 }
});

test("pinned Chromium defaults match the installed Playwright 1.63.0 bundle",async()=>{
 const packageUrl=import.meta.resolve("playwright-core/package.json");
 const {version}=JSON.parse(await readFile(new URL(packageUrl),"utf8"));
 assert.equal(version,"1.63.0","Playwright version changed. Review and update the pinned Chromium defaults.");
 const source=await readFile(new URL("./lib/coreBundle.js",packageUrl),"utf8");
 const definitions=[...source.matchAll(/\bdisabledFeatures\s*=\s*\[([^\]]*)\]/gu)];
 assert.equal(definitions.length,1,"Playwright's disabledFeatures array moved or changed shape.");
 const defaults=[...definitions[0][1].matchAll(/^\s*["']([\w-]+)["'],?\s*$/gmu)].map(match=>match[1]);
 assert.deepEqual(defaults,playwrightDefaultDisabledFeatures,"Playwright Chromium defaults drifted. Update the pinned list.");
});
