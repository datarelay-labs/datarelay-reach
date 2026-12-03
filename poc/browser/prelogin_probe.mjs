// Development G01 diagnostic. The local input file contains only the approved
// HTTPS origin and SPKI pin. The probe never submits a login or stores pixels.
import {readFile} from "node:fs/promises";
import {chromium} from "playwright";
import {openPinnedBrowserProxy} from "./pinned_browser_proxy.mjs";
import {allowPlaywrightRequest} from "./playwright_policy.mjs";
import {settings} from "./target_settings.mjs";

const [, , file, mode="HUMAN"]=process.argv;
if(!file||!["HUMAN","HUMAN_VERIFIED"].includes(mode)){
 console.error("Usage: node poc/browser/prelogin_probe.mjs <approved-target.json> [HUMAN|HUMAN_VERIFIED]");
 process.exit(2);
}

const result={mode,stage:"target",field_visible:false,input_accepted:false,frames:0,admitted:0,denied:0};
let browser,relay;
try{
 const raw=await readFile(file,"utf8");
 if(Buffer.byteLength(raw)>2048)throw Error("Invalid target settings");
 const target=JSON.parse(raw);
 if(Object.getPrototypeOf(target)!==Object.prototype||Object.keys(target).length!==2||
    typeof target.origin!=="string"||typeof target.pin!=="string"||!settings(target.origin,target.pin).pin)
  throw Error("Invalid target settings");
 result.stage="relay";
 relay=await openPinnedBrowserProxy({...target,allowRequest:request=>{
  const allowed=allowPlaywrightRequest({...request,mode});
  if(allowed)result.admitted++;
  else result.denied++;
  return allowed;
 }});
 result.stage="browser";
 browser=await chromium.launch({chromiumSandbox:true,proxy:relay.proxy,args:relay.args});
 const context=await browser.newContext({viewport:{width:1280,height:720},serviceWorkers:"block",acceptDownloads:false});
 const page=await context.newPage();
 await page.screencast.start({onFrame:()=>result.frames++,size:{width:1280,height:720}});
 result.stage="navigation";
 const started=performance.now();
 await page.goto(new URL("/",target.origin).href,{waitUntil:"domcontentloaded",timeout:25000});
 result.stage="actionable_field";
 const input=page.locator('input:visible:is(:not([type]),[type="text"],[type="email"]):not([autocomplete*="password"],[autocomplete="one-time-code"])').first();
 await input.waitFor({state:"visible",timeout:25000});
 result.field_visible=true;
 result.boot_ms=Math.round(performance.now()-started);
 if(await input.isEditable()){
  const initial=await input.inputValue();
  if(initial===""){
   await input.fill("probe");
   result.input_accepted=(await input.inputValue())==="probe";
   await input.clear();
  }
 }
 await page.screencast.stop();
 result.stage="complete";
 if(!result.input_accepted||result.frames===0)process.exitCode=1;
}catch{
 process.exitCode=1;
}finally{
 try{await browser?.close();}finally{await relay?.close();}
 console.log(JSON.stringify(result));
}
