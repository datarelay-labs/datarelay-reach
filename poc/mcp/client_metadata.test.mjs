import {test} from "node:test";
import assert from "node:assert/strict";
import {createRedirectPolicy} from "./redirect_policy.mjs";
import {createClientMetadataResolver,parseClientMetadataId} from "./client_metadata.mjs";

const ID="https://chatgpt.com/oauth/client.json";
const policy=createRedirectPolicy();
const doc=(over={})=>({client_id:ID,client_name:"ChatGPT",redirect_uris:["https://chatgpt.com/connector_platform_oauth_redirect","https://chatgpt.com/connector/oauth/abc123"],
 token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"],...over});
const json=(value,over={})=>({status:200,headers:{"content-type":"application/json; charset=utf-8",...over.headers},body:Buffer.from(typeof value==="string"?value:JSON.stringify(value)),...over.rest});
function harness({answers=["104.18.1.1"],response=json(doc()),clock=()=>0}={}){
 const calls={lookup:[],request:[]},events=[];
 const resolver=createClientMetadataResolver({callbackAllowed:policy.callbackAllowed,clock:()=>clock(),
  lookup:async host=>{calls.lookup.push(host);if(answers instanceof Error)throw answers;return answers;},
  request:async args=>{calls.request.push(args);if(typeof response==="function")return response(args);return response;},
  onDiagnostic:event=>events.push(event)});
 return {resolver,calls,events};
}

test("client identifier syntax is strict and rejected before any lookup",async()=>{
 for(const id of ["http://chatgpt.com/oauth/client.json","https://chatgpt.com/","https://chatgpt.com","https://chatgpt.com:8443/c.json",
  "https://127.0.0.1/c.json","https://[::1]/c.json","https://localhost/c.json","https://intranet/c.json","https://user@chatgpt.com/c.json",
  "https://chatgpt.com/c.json?x=1","https://chatgpt.com/c.json#x","https://chatgpt.com/a/../c.json","https://chatgpt.com/%2e%2e/c.json",
  "https://chatgpt.com//c.json","https://chatgpt.com/c json","https://CHATGPT.com/c.json","https://chatgpt.com/"+"a".repeat(2100),"opaque-id",42,null,undefined]){
  assert.equal(parseClientMetadataId(id),null,String(id).slice(0,60));
 }
 assert.ok(parseClientMetadataId(ID));
 assert.ok(parseClientMetadataId("https://client.example.org/oauth/metadata.json"));
 const h=harness();
 assert.equal(await h.resolver.resolve("https://127.0.0.1/c.json"),undefined);
 assert.equal(h.calls.lookup.length+h.calls.request.length,0);
});

test("a valid metadata document becomes a public PKCE client and is cached briefly",async()=>{
 let now=0;const h=harness({clock:()=>now});
 const client=await h.resolver.resolve(ID);
 assert.equal(client.client_id,ID);
 assert.deepEqual(client.redirect_uris,doc().redirect_uris);
 assert.equal(client.token_endpoint_auth_method,"none");
 assert.equal(client.client_secret,undefined);
 assert.ok(Object.isFrozen(client));
 assert.equal(h.calls.request.length,1);
 assert.deepEqual({host:h.calls.request[0].address,hostname:h.calls.request[0].hostname,path:h.calls.request[0].path},{host:"104.18.1.1",hostname:"chatgpt.com",path:"/oauth/client.json"});
 await h.resolver.resolve(ID);assert.equal(h.calls.request.length,1,"cached");
 now=61_000;await h.resolver.resolve(ID);assert.equal(h.calls.request.length,2,"default lifetime is 60 seconds");
});

test("cache lifetime honours Cache-Control, Age and Vary and never exceeds five minutes",async()=>{
 const cases=[[{"cache-control":"no-store"},1],[{"cache-control":"private, max-age=100"},1],[{"cache-control":"no-cache"},1],
  [{"cache-control":"max-age=3600"},0],[{"cache-control":"max-age=100","age":"100"},1],[{vary:"*"},1],[{"cache-control":"max-age=abc"},1]];
 for(const [headers,refetch] of cases){
  let now=0;const h=harness({clock:()=>now,response:json(doc(),{headers})});
  await h.resolver.resolve(ID);now=10_000;await h.resolver.resolve(ID);
  assert.equal(h.calls.request.length,refetch?2:1,JSON.stringify(headers));
 }
 let now=0;const h=harness({clock:()=>now,response:json(doc(),{headers:{"cache-control":"max-age=3600"}})});
 await h.resolver.resolve(ID);now=301_000;await h.resolver.resolve(ID);assert.equal(h.calls.request.length,2);
});

test("only public addresses are fetched and the validated address is the one connected to",async()=>{
 for(const answers of [["127.0.0.1"],["10.0.0.5"],["172.16.1.1"],["192.168.1.1"],["100.64.0.1"],["169.254.169.254"],["0.0.0.0"],["::1"],["fe80::1"],["fc00::1"],
  ["::ffff:127.0.0.1"],["::ffff:7f00:1"],["::ffff:a9fe:a9fe"],["104.18.1.1","10.0.0.1"],["224.0.0.1"],[],["not-an-ip"],new Error("ENOTFOUND")]){
  const h=harness({answers});
  assert.equal(await h.resolver.resolve(ID),undefined,JSON.stringify(answers instanceof Error?"error":answers));
  assert.equal(h.calls.request.length,0);
 }
 const h=harness({answers:["2606:4700::6810:84e5","104.18.1.1"]});
 assert.ok(await h.resolver.resolve(ID));assert.equal(h.calls.request[0].address,"2606:4700::6810:84e5");
});

test("responses must be a small, direct JSON 200 whose contents match the identifier",async()=>{
 const bad=[
  ["redirect",{status:302,headers:{location:"https://evil.invalid/"},body:Buffer.alloc(0)}],
  ["not found",{status:404,headers:{"content-type":"application/json"},body:Buffer.from("{}")}],
  ["html",{status:200,headers:{"content-type":"text/html"},body:Buffer.from(JSON.stringify(doc()))}],
  ["no type",{status:200,headers:{},body:Buffer.from(JSON.stringify(doc()))}],
  ["oversize",{status:200,headers:{"content-type":"application/json"},body:Buffer.alloc(64*1024+1,32)}],
  ["not json",json("{nope")],["array",json("[]")],["null",json("null")],
  ["id mismatch",json(doc({client_id:"https://chatgpt.com/other.json"}))],["id missing",json(doc({client_id:undefined}))],
  ["client secret",json(doc({client_secret:"x"}))],["secret expiry",json(doc({client_secret_expires_at:0}))],["software statement",json(doc({software_statement:"x"}))],
  ["private_key_jwt",json(doc({token_endpoint_auth_method:"private_key_jwt"}))],
  ["secret post",json(doc({token_endpoint_auth_method:"client_secret_post"}))],
  ["methods without none",json(doc({token_endpoint_auth_method:undefined,token_endpoint_auth_methods_supported:["private_key_jwt"]}))],
  ["no code grant",json(doc({grant_types:["client_credentials"]}))],["implicit",json(doc({response_types:["token"]}))],
  ["no redirects",json(doc({redirect_uris:[]}))],["missing redirects",json(doc({redirect_uris:undefined}))],
  ["foreign redirect",json(doc({redirect_uris:["https://evil.invalid/callback"]}))],
  ["mixed foreign redirect",json(doc({redirect_uris:["https://chatgpt.com/connector_platform_oauth_redirect","https://evil.invalid/callback"]}))],
  ["non-string redirect",json(doc({redirect_uris:[42]}))],
  ["too many redirects",json(doc({redirect_uris:Array.from({length:9},(_,i)=>"https://chatgpt.com/connector/oauth/a"+i)}))],
  ["web app with loopback",json(doc({application_type:"web",redirect_uris:["http://127.0.0.1:7000/callback"]}))],
  ["unknown application type",json(doc({application_type:"service"}))]];
 for(const [name,response] of bad){
  const h=harness({response});
  assert.equal(await h.resolver.resolve(ID),undefined,name);
 }
 for(const response of [json(doc({application_type:"native",redirect_uris:["http://127.0.0.1:7000/callback"]})),
  json(doc({application_type:"web"})),json(doc({token_endpoint_auth_method:undefined,token_endpoint_auth_methods_supported:["none","private_key_jwt"]})),
  json(doc({grant_types:undefined,response_types:undefined})),json(doc(),{headers:{"content-type":"application/client-metadata+json"}})]){
  const h=harness({response});assert.ok(await h.resolver.resolve(ID),JSON.stringify(response.headers));
 }
});

test("fetch failures, timeouts and bursts are bounded and never throw",async()=>{
 const failing=harness({response:()=>{throw new Error("socket hang up");}});
 assert.equal(await failing.resolver.resolve(ID),undefined);
 let release;const gate=new Promise(resolve=>{release=resolve;});
 const h=harness({response:async()=>{await gate;return json(doc());}});
 const ids=Array.from({length:10},(_,i)=>"https://chatgpt.com/oauth/c"+i+".json");
 const running=ids.map(id=>h.resolver.resolve(id));
 await new Promise(resolve=>setTimeout(resolve,20));
 assert.equal(h.calls.request.length,8,"at most eight concurrent discoveries");
 release();const results=await Promise.all(running);
 assert.equal(results.filter(Boolean).length,0,"documents naming another client_id are refused");
 assert.ok(h.events.some(event=>event.reason==="busy"));
});

test("diagnostics name the reason without leaking document contents or addresses",async()=>{
 const h=harness({response:json(doc({client_secret:"super-secret-value"}))});
 await h.resolver.resolve(ID);
 const text=JSON.stringify(h.events);
 assert.ok(h.events.some(event=>event.kind==="client_metadata"&&event.reason==="document_invalid"));
 assert.equal(text.includes("super-secret-value"),false);assert.equal(text.includes("104.18.1.1"),false);
});

test("the cache is bounded to 128 documents",async()=>{
 const h=harness({response:args=>json(doc({client_id:"https://chatgpt.com"+args.path}))});
 for(let i=0;i<200;i++)assert.ok(await h.resolver.resolve("https://chatgpt.com/oauth/c"+i+".json"));
 assert.ok(h.resolver.size()<=128);
});

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const okResponse=()=>json(doc());
test("one deadline bounds DNS, connection and response together",async()=>{
 const events=[];
 const hang=createClientMetadataResolver({callbackAllowed:policy.callbackAllowed,deadlineMs:60,onDiagnostic:event=>events.push(event),
  lookup:()=>new Promise(()=>{}),request:async()=>okResponse()});
 const started=Date.now();
 assert.equal(await hang.resolve(ID),undefined);
 assert.ok(Date.now()-started<1000,"a stalled resolver cannot hold the authorization request");
 assert.ok(events.some(event=>event.reason==="deadline"));
 // The slot is released at the deadline: more than eight stalled lookups in a row never wedge the resolver.
 for(let i=0;i<12;i++)assert.equal(await hang.resolve("https://chatgpt.com/oauth/h"+i+".json"),undefined);
 assert.equal(events.filter(event=>event.reason==="busy").length,0);
});
test("work that finishes after the deadline is discarded, not fetched or cached",async()=>{
 const requests=[];
 const late=createClientMetadataResolver({callbackAllowed:policy.callbackAllowed,deadlineMs:40,
  lookup:async()=>{await sleep(120);return ["104.18.1.1"];},request:async args=>{requests.push(args);return okResponse();}});
 assert.equal(await late.resolve(ID),undefined);
 await sleep(250);
 assert.equal(requests.length,0,"no request after the deadline");
 assert.equal(late.size(),0);
});
test("the request only gets the time left after DNS",async t=>{
 t.mock.timers.enable({apis:["Date","setTimeout"],now:0});
 const seen=[];
 const resolver=createClientMetadataResolver({callbackAllowed:policy.callbackAllowed,deadlineMs:2000,
  lookup:async()=>{await sleep(80);return ["104.18.1.1"];},request:async args=>{seen.push(args);return okResponse();}});
 const result=resolver.resolve(ID);
 t.mock.timers.tick(80);
 assert.ok(await result);
 assert.deepEqual([seen[0].timeoutMs,seen[0].connectTimeoutMs],[1920,1920]);
});
test("the deadline is validated",()=>{
 for(const deadlineMs of [0,-1,1.5,"8000",30001])assert.throws(()=>createClientMetadataResolver({callbackAllowed:policy.callbackAllowed,deadlineMs}),/Trusted client metadata configuration required/u);
});
