import assert from "node:assert/strict";
import {test} from "node:test";
import {createExactOriginMatcher,createSiteMatcher} from "./same_site.mjs";
import {prepareRestore} from "./session_restore.mjs";

const origin="https://app.example.com";
const sibling="https://docs.example.com";
const item={name:"token",value:"synthetic"};
const cookie=(domain,name=domain)=>({domain,name,value:"synthetic",path:"/",expires:-1,httpOnly:true,secure:true,sameSite:"Lax"});
const storage=(origin,localStorage=[item])=>({origin,localStorage});

test("restore filters cookie domains and exact storage origins, preserving the approved scope",()=>{
 const state={
  cookies:[cookie(".app.example.com"),cookie("docs.example.com"),cookie("example.net"),
   cookie("app.example.com@evil.example.net"),cookie("evil.example.net/app.example.com"),
   {...cookie("app.example.com","expired"),expires:1}],
  origins:[storage(origin),storage(sibling),storage("https://example.net"),
   storage(origin+":8443"),storage(origin+"/path"),storage("http://app.example.com")]
 };
 const approved=prepareRestore(state,createSiteMatcher(origin),origin);
 assert.deepEqual(approved.cookies,state.cookies.slice(0,2));
 assert.deepEqual(approved.items,[{origin,...item},{origin:sibling,...item}]);
 const exact=prepareRestore(state,createExactOriginMatcher(origin),origin);
 assert.deepEqual(exact.cookies,state.cookies.slice(0,1));
 assert.deepEqual(exact.items,[{origin,...item}]);
 const alternatePort=origin+":8443";
 assert.deepEqual(prepareRestore(state,createExactOriginMatcher(alternatePort),alternatePort),
  {cookies:state.cookies.slice(0,1),items:[{origin:alternatePort,...item}],dropped:{cookies:0,items:0}});
 assert.deepEqual(approved.dropped,{cookies:0,items:0},"what is another site's is not missing");
});

test("restore caps cookie count, localStorage count and UTF-8 value bytes across origins",()=>{
 const matcher=createSiteMatcher(origin);
 const cookies=Array.from({length:201},(_,i)=>cookie("app.example.com","cookie-"+i));
 const entries=Array.from({length:501},(_,i)=>({name:"item-"+i,value:"x"}));
 const counted=prepareRestore({cookies,origins:[storage(origin,entries.slice(0,250)),storage(sibling,entries.slice(250))]},matcher,origin);
 assert.equal(counted.cookies.length,200);
 assert.equal(counted.items.length,500);
 assert.deepEqual(counted.dropped,{cookies:1,items:1});
 const full={name:"full",value:"é".repeat(512*1024)};
 const bounded=prepareRestore({origins:[storage(origin,[full]),storage(sibling)]},matcher,origin);
 assert.deepEqual(bounded.items.map(({name})=>name),["full"]);
 assert.equal(Buffer.byteLength(bounded.items[0].value),1024*1024);
});

test("invalid state raises a typed error without echoing its input",()=>{
 for(const input of ["synthetic-secret",null,[],42]){
  assert.throws(()=>prepareRestore(input,createSiteMatcher(origin),origin),
   {code:"INVALID_STATE",message:"Session state INVALID_STATE"});
 }
});
