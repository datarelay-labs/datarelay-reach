import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {chromium} from "playwright";
import {createBrowserNavigation} from "./playwright_navigation.mjs";
import {dpBrowserSurfaces} from "./dp_browser_surfaces.mjs";
import {createSessionArtifacts} from "./session_artifacts.mjs";

const origin="https://fixture.invalid";
const hash=bytes=>createHash("sha256").update(bytes).digest("hex");

const createDpNavigation=(page,origin,verify,options)=>
 createBrowserNavigation(page,origin,verify,{...options,product:dpBrowserSurfaces});

test("Chromium captures original device pixels, rerenders responsive layouts and restores the viewport",{timeout:30000},async()=>{
 const browser=await chromium.launch({headless:true});
 try{
   const viewport={width:800,height:500};
   const context=await browser.newContext({viewport,deviceScaleFactor:2});
   const page=await context.newPage();
   // Playwright serves the fixture document. Wide-view red and other
   // renders green distinguish fresh responsive rendering from resampling.
   await page.route(origin+"/home",route=>route.fulfill({contentType:"text/html",body:`<!doctype html>
     <style>body{margin:0;background:#00ff00} main{height:650px}
     button{width:120px;height:32px} input{display:block;width:80px;height:24px}
     @media(min-width:1250px){body{background:#ff0000}}</style>
     <main><button>Search</button><input value="masked value"></main>`}));
   await page.goto(origin+"/home");
   await page.evaluate(()=>window.scrollTo(0,50));
   const verify=async()=>({authenticated:true});
   const artifacts=createSessionArtifacts({origin,verify});
   const ui=createDpNavigation(page,origin,verify,{artifacts,deviceScaleFactor:2,captureAllowed:()=>true});
   async function capture(input,width,height){
     const result=await ui.capture(input);
     assert.equal(result.status,"OK",JSON.stringify(result));
     const {data}=result;
     assert.deepEqual([data.width,data.height,data.masked],[width,height,true]);
     const downloaded=await artifacts.read(data.id);
     assert.equal(downloaded.status,"OK");
     const bytes=downloaded.data.bytes;
     assert.equal(bytes.length,data.bytes);
     assert.equal(hash(bytes),data.sha256);
     return bytes;
   }
   const fhd=await capture({kind:"viewport",resolution:"fhd"},1920,1080);
   const qhd=await capture({kind:"viewport",resolution:"qhd"},2560,1440);
   const uhd=await capture({kind:"viewport",resolution:"uhd"},3840,2160);
   assert.deepEqual(page.viewportSize(),viewport);
   assert.equal(await page.evaluate(()=>scrollY),50);

   const pixel=(png,x,y)=>page.evaluate(async({encoded,x,y})=>{
     const img=await createImageBitmap(new Blob([Uint8Array.from(atob(encoded),byte=>byte.charCodeAt(0))],{type:"image/png"}));
     const canvas=new OffscreenCanvas(1,1),ctx=canvas.getContext("2d");
     ctx.drawImage(img,x,y,1,1,0,0,1,1);
     img.close();
     return [...ctx.getImageData(0,0,1,1).data];
   },{encoded:png.toString("base64"),x,y});
   assert.deepEqual(await pixel(fhd,150,150),[0,255,0,255]);
   assert.deepEqual(await pixel(qhd,150,150),[255,0,0,255]);
   assert.deepEqual(await pixel(uhd,150,150),[255,0,0,255]);

   await capture({kind:"region",rect:{x:120,y:80,width:120,height:70}},240,140);
   await capture({kind:"element",control:"search"},240,64);
   assert.equal(await page.evaluate(()=>scrollY),50);
   const full=await capture({kind:"full_page"},1600,1300);
   assert.deepEqual(await pixel(full,30,80),[255,0,255,255],"sensitive input is masked in the original PNG");
   await capture({kind:"tile",rect:{x:0,y:550,width:300,height:100}},600,200);
   assert.deepEqual(await ui.capture({kind:"region",rect:{x:790,y:0,width:11,height:10}}),{status:"CAPTURE_LIMIT"});
   assert.deepEqual(await ui.capture({kind:"viewport",resolution:"arbitrary"}),{status:"INVALID_INPUT"});
   await page.locator("main").evaluate(node=>{node.style.height="2800px";});
   assert.deepEqual(await ui.capture({kind:"full_page"}),{status:"CAPTURE_LIMIT"});
   await page.locator("input").evaluate(node=>node.type="password");
   assert.deepEqual(await ui.capture({kind:"viewport",resolution:"uhd"}),{status:"FORBIDDEN"});
   assert.deepEqual(page.viewportSize(),viewport);
   artifacts.close();
 }finally{await browser.close();}
});
