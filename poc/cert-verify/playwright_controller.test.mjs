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
     pin:"sha256//"+Buffer.alloc(32).toString("base64"),owner:"owner-fixture",connectAddress:"93.184.216.34",generic:true}:null;}});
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

test("a service lease is released exactly when its request can no longer become a binding",async()=>{
 const resource="https://fixture.invalid/mcp";
 const pin="sha256//"+Buffer.alloc(32).toString("base64");
 let released=0,contexts=[],opened=[],failOpen=false;
 const target=(extra={})=>({origin:"https://dp-fixture.invalid",pin,connectAddress:"93.184.216.34",owner:"alice",generic:true,release:()=>{released++;},...extra});
 let next=()=>target();
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:30000,idleTtlMs:1800000,
  authorizeOwner:async()=>"alice",publishLogin:async()=>true,ownerChannelReady:async()=>true,
  identify:()=> "alice",
  admit:async(request,context)=>{contexts.push(context);return next(request);},
  openBinding:async options=>{opened.push(options);if(failOpen)throw Error("browser unavailable");return {options,dispose:async()=>{}};}});
 const make=()=>{const abort=new AbortController();return {abort,request:{request_id:"r"+Math.random(),resource,signal:abort.signal}};};
 // the member context from consent reaches admission untouched
 let one=make();
 assert.equal(await controller.approve(one.request,{member:"alice"}),true);
 assert.deepEqual(contexts,[{member:"alice"}]);
 // approved but never prepared: aborting the request releases the lease once
 one.abort.abort();one.abort.abort();
 assert.equal(released,1);
 // an admission the controller refuses is released immediately
 next=()=>target({generic:false,account:"alice-dp"});
 one=make();assert.equal(await controller.approve(one.request,{member:"alice"}),false);
 assert.equal(released,2);
 next=()=>target({origin:"http://insecure.invalid"});
 one=make();assert.equal(await controller.approve(one.request,{member:"alice"}),false);
 assert.equal(released,3);
 next=()=>null;
 one=make();assert.equal(await controller.approve(one.request,{member:"alice"}),false);
 assert.equal(released,3);
 // a failed browser launch releases the lease
 next=()=>target();failOpen=true;
 one=make();assert.equal(await controller.approve(one.request,{member:"alice"}),true);
 await assert.rejects(controller.prepareNativeBinding(one.request,()=>{}),/browser unavailable/);
 assert.equal(released,4);
 // a bound session keeps its lease until the binding itself closes; abort afterwards does not free it
 failOpen=false;
 let closedCalls=0;
 one=make();assert.equal(await controller.approve(one.request,{member:"alice"}),true);
 const binding=await controller.prepareNativeBinding(one.request,()=>{closedCalls++;});
 assert.equal(opened.at(-1).idleTtlMs,1800000);
 assert.equal(opened.at(-1).connectAddress,"93.184.216.34");
 one.abort.abort();
 assert.equal(released,4);
 opened.at(-1).onClosed();opened.at(-1).onClosed();
 assert.equal(released,4);assert.equal(closedCalls,2);
 await binding.dispose();await binding.dispose();
 assert.equal(released,5);
 // closing the controller frees leases that were approved but not yet prepared
 one=make();assert.equal(await controller.approve(one.request,{member:"alice"}),true);
 await controller.close();
 assert.equal(released,6);
 assert.equal(controller.consentIdentify(),"alice");assert.equal(controller.consentSignInPath,null);
});

test("the Universal Browser binding admits every request and reports no policy denial",async()=>{
 const resource="https://fixture.invalid/mcp";
 const pin="sha256//"+Buffer.alloc(32).toString("base64");
 const events=[],opened=[];
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:30000,idleTtlMs:1800000,
  authorizeOwner:async()=>"alice",publishLogin:async()=>true,ownerChannelReady:async()=>true,identify:()=>"alice",
  onDiagnostic:event=>events.push(event),
  admit:async()=>({origin:"https://app.example.com",pin,connectAddress:"93.184.216.34",owner:"alice",generic:true,release:()=>{}}),
  openBinding:async options=>{opened.push(options);return {dispose:async()=>{}};}});
 const abort=new AbortController(),request={request_id:"r1",resource,signal:abort.signal};
 assert.equal(await controller.approve(request,{member:"alice"}),true);
 await controller.prepareNativeBinding(request,()=>{});
 const allow=opened[0].allowRequest;
 const ask=(mode,path,search="",fetchDest="empty")=>allow({url:new URL("https://app.example.com"+path+search),
  method:"GET",mode,fetchDest,contentType:undefined,body:Buffer.alloc(0)});
 assert.equal(opened[0].generic,true);
 assert.equal(opened[0].account,undefined);
 for(const mode of ["HUMAN_VERIFIED","AI"])
  for(const path of ["/api/devices","/api/cases/9f8e7d6c5b4a3210","/anything/new","/login"])
   assert.equal(ask(mode,path),true,mode+" "+path);
 assert.deepEqual(events.filter(event=>event.kind==="native_policy"),[]);
});

test("universal controller admits an explicitly generic target without a DP account",async()=>{
 const resource="https://fixture.invalid/mcp";
 const target={origin:"https://app.example.com",pin:"sha256//"+Buffer.alloc(32).toString("base64"),
  connectAddress:"93.184.216.34",owner:"alice",generic:true};
 const opened=[];
 const options={resource,loginTtlMs:5000,sessionTtlMs:30000,authorizeOwner:async()=>"alice",
  publishLogin:async()=>true,ownerChannelReady:async()=>true,admit:async()=>target,
  openBinding:async options=>{opened.push(options);return {dispose:async()=>{}};}};
 const request={resource,signal:new AbortController().signal};
 const universal=createPlaywrightController({...options});
 assert.equal(await universal.approve(request),true);
 await universal.prepareNativeBinding(request,()=>{});
 assert.equal(opened[0].generic,true);
 assert.equal(opened[0].account,undefined);
 await universal.close();
 // A target that names a DP account is not a Browser target any more.
 const legacy=createPlaywrightController({...options,admit:async()=>({...target,generic:false,account:"alice-dp"})});
 assert.equal(await legacy.approve(request),false);
 await legacy.close();
});

test("the approved profile key stays bound to the admitted target across a profile save",async()=>{
 const resource="https://fixture.invalid/mcp";
 const pin="sha256//"+Buffer.alloc(32).toString("base64");
 let current="generic-profile";
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:30000,
  authorizeOwner:async()=>"alice",publishLogin:async()=>true,ownerChannelReady:async()=>true,
  profileKey:()=>current,
  admit:async()=>({generic:true,owner:"alice",origin:"https://app.example.com",pin,
   connectAddress:"93.184.216.34",profileKey:"generic-profile"}),
  openBinding:async options=>{assert.equal(options.origin,"https://app.example.com");return {dispose:async()=>{}};}});
 try{
  const request={resource,signal:new AbortController().signal};
  assert.equal(await controller.approve(request),true);
  current="dp-profile";
  assert.equal(controller.consentAdoptionKey("alice"),"dp-profile");
  assert.equal(controller.approvedProfileKey(request),"generic-profile");
  const binding=await controller.prepareNativeBinding(request);
  await binding.dispose();
  assert.equal(controller.approvedProfileKey(request),undefined);
 }finally{await controller.close();}
});

test("UB12 trusted site allocation forwards the destination policy and opens an independent viewer",async t=>{
 const resource="https://fixture.invalid/mcp";
 const owner="alice";
 const signal=new AbortController().signal;
 const page={};
 const resolveDestination=async()=> "93.184.216.35";
 const profile={origin:"https://app.example",pin:"sha256//"+Buffer.alloc(32).toString("base64"),
   connectAddress:"93.184.216.34",source:"ca"};
 let prepare,viewerUrl;
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:30000,
   authorizeOwner:async()=>owner,ownerChannelReady:async()=>true,
   admit:async()=>assert.fail("secondary site must use its own workspace reservation"),
   publishLogin:async()=>assert.fail("secondary viewer must not resume OAuth enrollment"),
   resolveDestination,siteConsent:options=>{prepare=options.prepare;return ()=>{};},
   openBinding:async options=>{
     assert.equal(options.generic,true);
     assert.equal(options.signal,signal);
     assert.equal(options.origin,profile.origin);
     assert.equal(options.resolveDestination,resolveDestination);
     assert.equal(options.nativeCertificateException,false);
     const lease=await options.attachHuman({page,signal,ready:async()=>true,cancelSignIn:()=>{},
       returnControl:async()=>true});
     return {dispose:lease.close};
   }});
 t.after(()=>controller.close());
 controller.siteConsentRouter({});
 const binding=await prepare({profile,signal,owner,onEnded:()=>{},onViewer:url=>{viewerUrl=url;},
   verify:async returned=>await returned()});
 assert.match(viewerUrl,/^https:\/\/fixture\.invalid\/native-login\/[0-9a-f-]{36}\/$/u);
 assert.equal(await binding.dispose(),true);
});

test("a registry record with an account signs in through the Universal Browser and the browser never receives the account",async t=>{
 const resource="https://fixture.invalid/mcp",owner="fixture";
 const profile={origin:"https://app.example",pin:"sha256//"+Buffer.alloc(32).toString("base64"),
   connectAddress:"93.184.216.34",source:"ca",site_id:"fixture",generic:false,account:"fixture-account"};
 const opened=[],leases=[];
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:30000,
   authorizeOwner:async()=>owner,ownerChannelReady:async()=>true,admit:async()=>null,publishLogin:async()=>true,
   siteConsent:()=>()=>{},
   openBinding:async options=>{
     opened.push(options);
     const lease=await options.attachHuman({page:{},signal:options.signal,ready:async()=>true,cancelSignIn:()=>{},returnControl:async()=>true});
     leases.push(lease);
     return {dispose:async()=>{}};
   }});
 t.after(()=>controller.close());
 let viewerUrl;
 const binding=await controller.prepareRegistered({profile,owner,signal:new AbortController().signal,onEnded:()=>{},
   onViewer:url=>{viewerUrl=url;},verify:async()=>true});
 assert.ok(binding);
 assert.equal(opened.length,1);
 assert.equal(opened[0].generic,true);
 assert.equal(opened[0].account,undefined);
 assert.equal(opened[0].origin,profile.origin);
 assert.equal(opened[0].registeredSite,true);
 assert.match(viewerUrl,/^https:\/\/fixture\.invalid\/native-login\/[0-9a-f-]{36}\/$/u);
});

test("failed session restoration disposes the attempted browser and reopens a fresh trusted login",async t=>{
 const resource="https://fixture.invalid/mcp",owner="fixture";
 const profile={origin:"https://app.example",pin:"sha256//"+Buffer.alloc(32).toString("base64"),
   connectAddress:"93.184.216.34",source:"ca",site_id:"fixture"};
 const saved={cookies:[],origins:[]};
 const opened=[],events=[];
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:30000,
   authorizeOwner:async()=>owner,ownerChannelReady:async()=>true,admit:async()=>null,publishLogin:async()=>true,
   siteConsent:()=>()=>{},
   openBinding:async options=>{
     opened.push(options);
     if(options.restoreState){
       assert.equal(options.restoreState,saved);
       await options.onRestoreResult({outcome:"FAILED"});
       return {dispose:async()=>{events.push("closed");}};
     }
     events.push("fresh");
     return {dispose:async()=>{}};
   }});
 t.after(()=>controller.close());
 const result=await controller.prepareRegistered({profile,owner,signal:new AbortController().signal,restoreState:saved,
   onRestoreResult:async({outcome})=>{assert.equal(outcome,"FAILED");events.push("deleted");},
   beforeIdleClose:async()=>false,verify:async()=>true,onEnded:()=>{},onViewer:()=>{}});
 assert.ok(result);
 assert.equal(opened.length,2);
 assert.equal(opened[1].restoreState,undefined);
 assert.equal(opened[1].beforeIdleClose,opened[0].beforeIdleClose);
 assert.deepEqual(events,["deleted","closed","fresh"]);
});

test("PC1 trusted member approval leaves the public browser lazy",async t=>{
 const resource="https://fixture.invalid/mcp";
 let prepared=0,released=0;
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:null,idleTtlMs:30000,
   authorizeOwner:async()=>"alice",publishLogin:async()=>assert.fail("unexpected viewer"),
   ownerChannelReady:async()=>true,registry:{},siteConsent:()=>{},
   admit:async()=>({connectionOnly:true,owner:"alice",release:()=>{released++;}}),
   openBinding:async options=>{prepared++;return options;}
 });
 t.after(()=>controller.close());
 const request={resource,signal:new AbortController().signal};
 assert.equal(await controller.approve(request,{member:"bob"}),false);
 assert.equal(released,1);
 assert.equal(await controller.approve(request,{member:"alice"}),true);
 const lease=await controller.prepareNativeBinding(request,()=>assert.fail("unexpected site callback"));
 assert.equal(prepared,0);
 assert.equal(lease.browserControlAvailable(),false);
 const options=await controller.preparePublic({signal:request.signal,registeredOrigin:()=>null,onEnded:()=>{}});
 assert.equal(options.publicContext,true);
 for(const field of ["pin","restoreState","beforeIdleClose","attachHuman"])
   assert.equal(Object.hasOwn(options,field),false);
 assert.equal(prepared,1);
 await lease.dispose();
 assert.equal(released,2);
});

test("PC2 a request built for a grant kept across a restart is approved like a live one and reports the member-only profile",async t=>{
 const resource="https://fixture.invalid/mcp";
 let released=0;
 const controller=createPlaywrightController({resource,loginTtlMs:5000,sessionTtlMs:null,idleTtlMs:30000,
   authorizeOwner:async()=>"alice",publishLogin:async()=>assert.fail("unexpected viewer"),
   ownerChannelReady:async()=>true,registry:{},siteConsent:()=>{},
   admit:async()=>({connectionOnly:true,owner:"alice",release:()=>{released++;}}),
   openBinding:async()=>assert.fail("no browser is opened")
 });
 t.after(()=>controller.close());
 // The same shape the gateway builds when it brings a stored grant back.
 const request=Object.freeze({request_id:"00000000-0000-4000-8000-000000000000",client_id:"restored",redirect_uri:"urn:isoc:restored",resource,scope:"mcp:tools",connection_id:"grant-1",signal:new AbortController().signal});
 assert.equal(await controller.approve(request,Object.freeze({member:"alice",rehydrate:true,abort:()=>{}})),true);
 assert.equal(controller.approvedProfileKey(request),"member-only");
 const lease=await controller.prepareNativeBinding(request,()=>assert.fail("unexpected callback"));
 assert.equal(lease.browserControlAvailable(),false);
 await lease.dispose();
 assert.equal(released,1);
});
