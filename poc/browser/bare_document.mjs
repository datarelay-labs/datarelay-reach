// A document of the registered site that holds nothing of the site's web application.
//
// The Native API needs the site's address, its cookies and the browser's `fetch`, and not one thing of the application. Loading the
// application only to ask the product who is signed in cost some twenty seconds of every Work. This document is answered here, without
// a request to the site, at the address the application starts at: same origin, same cookies, nothing to draw and nothing that computes.
// Who uses the page as a page gets the application first (playwright_session.mjs, `openApplication`).
//
// The product tells its own web application with a mark in the document whether it runs as a service. Here nobody can know, and
// what depends on it has to refuse rather than guess: the mark says that it does.
const BARE='<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="origin"><meta name="saasEnabled" data-value="true"></head><body></body></html>';

/** Puts the empty document into `page`. `present()` tells whether it is still the one that is there. */
export async function openBareDocument(page,origin){
 const address=origin+"/";
 const asked=url=>url.href===address;
 await page.route(asked,route=>route.request().isNavigationRequest()?
  route.fulfill({status:200,contentType:"text/html; charset=utf-8",headers:{"cache-control":"no-store"},body:BARE}):route.fallback());
 let document;
 try{
  await page.goto(address,{waitUntil:"commit",timeout:5000});
  document=await page.evaluateHandle(()=>globalThis.document);
 }finally{await page.unroute(asked);}
 // The handle belongs to this one document: it stops answering when another one takes its place.
 return Object.freeze({page,present:()=>document.evaluate(()=>true).catch(()=>false)});
}
