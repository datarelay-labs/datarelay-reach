// Rev20 Native Login UX: the link returned by site_add/site_login lands on the target site's sign-in viewer.
// There is no management page, no second "Start or redo sign-in" click and no intermediate confirmation page.
import assert from "node:assert/strict";
import http from "node:http";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";
import express from "express";
import {createMemberChannel,hashInvitation} from "./member_channel.mjs";
import {createDpTargetPolicy} from "./dp_target.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {genericLoginHtml,loginHtml,loginCss} from "./native_login_view.mjs";
import {OPEN_FAILURE_CAUSES,openFailureMessage} from "./open_failure.mjs";

const origin="https://service.example";
const pin="sha256//"+"A".repeat(43)+"=";
const aliceCode="a".repeat(40),bobCode="b".repeat(40);
const viewer=n=>origin+"/native-login/11111111-2222-3333-4444-"+String(n).padStart(12,"0")+"/";
const form=values=>new URLSearchParams(values).toString();
const uuidPattern=/^[0-9a-f-]{36}$/u;

async function serve(router){
 const app=express();
 app.use("/native-login",router);
 const server=http.createServer(app);
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const port=server.address().port;
 const call=(method,path,{headers={},body}={})=>new Promise((resolve,reject)=>{
  const req=http.request({host:"127.0.0.1",port,method,path,headers:{...headers,...(body?{"content-type":"application/x-www-form-urlencoded","content-length":Buffer.byteLength(body)}:{})}},res=>{
   const chunks=[];res.on("data",chunk=>chunks.push(chunk));
   res.on("end",()=>resolve({status:res.statusCode,headers:res.headers,text:Buffer.concat(chunks).toString()}));
  });
  req.on("error",reject);req.end(body);
 });
 return {call,close:()=>new Promise(resolve=>{server.closeAllConnections();server.close(resolve);})};
}

async function harness(t,{prepared=[],capacity=3,prepare=null,diagnose=undefined,onActivate=()=>{}}={}){
 const directory=await mkdtemp(join(tmpdir(),"isoc-native-direct-"));
 t.after(()=>rm(directory,{recursive:true,force:true}));
 const dpPolicy=createDpTargetPolicy({resolve:async()=>["8.8.8.8"],probe:async()=>({authorized:true,hostnameOk:true,pin})});
 const channel=createMemberChannel({origin,members:[{id:"alice",codeHash:hashInvitation(aliceCode)},{id:"bob",codeHash:hashInvitation(bobCode)}],
  dpPolicy,registryDirectory:directory,genericEnabled:true,siteConsentEnabled:true,loginTtlMs:60000,maxSessions:4});
 t.after(()=>channel.close());
 const workspace=createBrowserWorkspace({owner:"grant",member:"alice",resource:origin+"/mcp",registry:channel.registry,capacity});
 t.after(()=>workspace.close());
 let viewerCount=0;
 const sites={
  start:()=>null,
  activate:(member,id,reason,options)=>{
   const answer=onActivate(id);
   if(answer&&typeof answer==="object")return answer;
   return member==="alice"?workspace.registered.activate(id,reason,options):null;
  },
  ticket:(member,request)=>member==="alice"?workspace.registered.ticket(member,request):null,
  has:(member,request)=>member==="alice"&&workspace.hasRequest(member,request),
  decline:(member,request)=>workspace.declineRequest(member,request),
  begin:(member,request,profile,prepare)=>member==="alice"?workspace.beginSite({connection:"grant",member,request,profile,prepare}):null
 };
 channel.attachWorkingSites({status:(member,id)=>member==="alice"?workspace.registered.status(id):null,
  activate:sites.activate,close:async(member,id)=>member==="alice"?workspace.registered.close(id):true});
 const router=express.Router();
 router.use("/site-add",channel.siteConsent({sites,diagnose,prepare:prepare??(async input=>{
  prepared.push(input.profile.origin);
  input.onViewer(viewer(++viewerCount));
  return {browserControlAvailable:()=>true,dispose:async()=>{}};
 })}));
 router.use((_req,res,next)=>{res.locals.siteConsentEnabled=true;next();},channel.router);
 const web=await serve(router);
 t.after(()=>web.close());
 const signIn=async(member,code,extra={})=>web.call("POST","/native-login/member/session",{headers:{Origin:origin},body:form({member,code,...extra})});
 const cookieOf=response=>response.headers["set-cookie"][0].split(";")[0];
 const [site]=(await channel.registry.add("alice",[{origin:"https://docs.example",alias:"Docs"}])).sites;
 return {channel,workspace,web,site,prepared,signIn,cookieOf,sites,
  link:workspace.registered.loginLink(site.site_id),get:(path,cookie)=>web.call("GET",path,{headers:cookie?{Cookie:cookie}:{}})};
}

test("the sign-in link of a registered site opens the target sign-in viewer without a confirmation or management page",async t=>{
 const h=await harness(t);
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const direct=new URL(h.link);
 assert.equal(direct.pathname,"/native-login/site-add");
 const response=await h.get(direct.pathname+direct.search,cookie);
 assert.equal(response.status,303,response.text);
 assert.equal(response.headers.location,viewer(1));
 assert.deepEqual(h.prepared,["https://docs.example"]);
 assert.equal(h.workspace.registered.status(h.site.site_id).auth_state,"login_required");
});

test("a link opened from another site signs the member in once and then lands on the target viewer, not the management page",async t=>{
 const h=await harness(t);
 const link=new URL(h.link);
 const entry=link.pathname+link.search;
 // The member console cookie is SameSite=Strict, so the first cross-site navigation carries no cookie.
 const first=await h.get(entry);
 assert.equal(first.status,200);
 assert.match(first.text,/http-equiv="refresh"/u);
 const bounced=first.text.match(/url=([^"]+)"/u)[1].replaceAll("&amp;","&");
 assert.ok(bounced.startsWith(entry),bounced);
 assert.deepEqual(h.prepared,[],"an unauthenticated visit prepares nothing");
 const second=await h.get(bounced);
 assert.equal(second.status,200);
 assert.match(second.text,/Invitation code/u);
 assert.match(second.text,/name="next"/u);
 assert.doesNotMatch(second.text,/Registered sites/u);
 assert.deepEqual(h.prepared,[]);
 const next=second.text.match(/name="next" value="([^"]+)"/u)[1].replaceAll("&amp;","&");
 const signed=await h.signIn("alice",aliceCode,{next});
 assert.equal(signed.status,303);
 assert.equal(signed.headers.location,next);
 const landed=await h.get(next,h.cookieOf(signed));
 assert.equal(landed.status,303);
 assert.equal(landed.headers.location,viewer(1));
});

test("the return target after sign-in is limited to the site sign-in links and keeps the member boundary",async t=>{
 const h=await harness(t);
 for(const next of ["https://evil.example/","//evil.example/","/native-login/member/","/native-login/site-add?site_id=x","/native-login/site-add?site_id="+h.site.site_id+"&x=1"])
  assert.equal((await h.signIn("alice",aliceCode,{next})).status,403,next);
 const bob=h.cookieOf(await h.signIn("bob",bobCode));
 const link=new URL(h.link);
 assert.equal((await h.get(link.pathname+link.search,bob)).status,404,"another member cannot open the sign-in");
 assert.deepEqual(h.prepared,[]);
});

test("a site that is already signed in shows no sign-in screen and starts no second session",async t=>{
 const h=await harness(t);
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const pending=await h.workspace.registered.activate(h.site.site_id);
 const request=new URL(pending.login_url).searchParams.get("request");
 const attempt=h.workspace.beginSite({connection:"grant",member:"alice",request,profile:{...h.site,generic:true},
  prepare:()=>({browserControlAvailable:()=>true,dispose:async()=>{}})});
 assert.equal(await attempt.verify(),true);
 assert.equal(h.workspace.registered.status(h.site.site_id).auth_state,"ready");
 const link=new URL(h.link);
 const response=await h.get(link.pathname+link.search,cookie);
 assert.equal(response.status,200);
 assert.match(response.text,/already signed in/iu);
 assert.doesNotMatch(response.text,/Registered sites|Start or redo sign-in|Start native sign-in/u);
 assert.deepEqual(h.prepared,[]);
});

test("the ticket link of a pending site opens the viewer directly and opening it twice reuses the same viewer",async t=>{
 const h=await harness(t);
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const pending=await h.workspace.registered.activate(h.site.site_id,"redo");
 const ticket=new URL(pending.login_url);
 assert.match(ticket.searchParams.get("request"),uuidPattern);
 const response=await h.get(ticket.pathname+ticket.search,cookie);
 assert.equal(response.status,303,response.text);
 assert.equal(response.headers.location,viewer(1));
 const link=new URL(h.link);
 const again=await h.get(link.pathname+link.search,cookie);
 assert.equal(again.status,303,again.text);
 assert.equal(again.headers.location,viewer(1),"the open viewer is shown again, no second browser session");
 assert.deepEqual(h.prepared,["https://docs.example"]);
});

test("the management page is a settings page that the sign-in path never needs, and its shortcut leads straight to the viewer",async t=>{
 const h=await harness(t);
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const settings=await h.get("/native-login/member/",cookie);
 assert.match(settings.text,/Registered sites/u);
 assert.match(settings.text,/Settings and management\. To sign in to a site, open the link your assistant gives you/u);
 const manager=await h.web.call("POST","/native-login/member/sites",{headers:{Origin:origin,Cookie:cookie},body:form({action:"login",site_id:h.site.site_id})});
 assert.equal(manager.status,303);
 const followed=new URL(manager.headers.location,origin);
 const redo=await h.get(followed.pathname+followed.search,cookie);
 assert.equal(redo.status,303,redo.text);
 assert.equal(redo.headers.location,viewer(1));
});

test("the sign-in link stays unusable for a visitor without a member console even after the bounce",async t=>{
 const h=await harness(t);
 const link=new URL(h.link);
 const entry=link.pathname+link.search;
 const bounced=await h.get(entry+"&b=1");
 assert.equal(bounced.status,200);
 assert.doesNotMatch(bounced.text,/http-equiv="refresh"/u,"no redirect loop");
 assert.match(bounced.text,/Invitation code/u);
 assert.deepEqual(h.prepared,[]);
});

// ---- MCP surface -------------------------------------------------------------------------------------------------
async function mcp(t,options){
 const h=await harness(t,options);
 const primary=h.workspace.addPrimary(h.site,Promise.resolve({browserControlAvailable:()=>true,dispose:async()=>{},
   reauthenticate:options?.reauthenticate??(async()=>viewer(7)),ui:{snapshot:()=>({status:"OK",data:{}})}}),null,"ai");
 const workspace=options?.activate?{...h.workspace,registered:{...h.workspace.registered,activate:options.activate(h.workspace.registered.activate)}}:h.workspace;
 const {handlers}=createBrowserMcpServer(null,{workspace,primarySite:primary,browserUi:{snapshot:()=>({status:"OK",data:{}})},browserControlAvailable:()=>true});
 const call=async(name,args={})=>JSON.parse((await handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
 return {...h,call};
}

test("site_login on a signed-in site returns ready without a login link and site_login force starts a new sign-in",async t=>{
 const h=await mcp(t);
 const ready=await h.call("site_login",{site_id:h.site.site_id});
 assert.equal(ready.status,"OK");
 assert.equal(ready.auth_state,"ready");
 assert.equal(ready.login_url,undefined,"a valid session needs no sign-in screen");
 const forced=await h.call("site_login",{site_id:h.site.site_id,force:true});
 assert.equal(forced.status,"OK");
 assert.notEqual(forced.auth_state,"ready");
 assert.equal(new URL(forced.login_url).origin,origin);
});

test("site_login with an origin registers the site and prepares its sign-in in one call",async t=>{
 const h=await mcp(t);
 const result=await h.call("site_login",{origin:"https://other.example"});
 assert.equal(result.status,"OK");
 assert.equal(result.origin,"https://other.example");
 assert.equal(result.auth_state,"login_required");
 assert.match(result.site_id,uuidPattern);
 assert.equal(new URL(result.login_url).origin,origin);
 assert.equal(h.channel.registry.list("alice").filter(site=>site.origin==="https://other.example").length,1);
 const again=await h.call("site_login",{origin:"https://other.example"});
 assert.equal(again.site_id,result.site_id,"the same origin is not registered twice");
 for(const bad of [{origin:"https://other.example",site_id:h.site.site_id},{origin:"http://insecure.example"},{origin:"https://x.example",force:"yes"}])
  assert.equal((await h.call("site_login",bad)).status,"INVALID_INPUT",JSON.stringify(bad));
});

test("a single site_add prepares the sign-in so its link opens the viewer at once",async t=>{
 const h=await mcp(t);
 const added=await h.call("site_add",{origin:"https://added.example"});
 assert.equal(added.status,"OK");
 assert.equal(added.auth_state,"login_required");
 assert.equal(new URL(added.login_url).origin,origin);
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const link=new URL(added.login_url);
 const response=await h.get(link.pathname+link.search,cookie);
 assert.equal(response.status,303,response.text);
 assert.match(response.headers.location,/^https:\/\/service\.example\/native-login\/[0-9a-f-]{36}\/$/u);
});

// ---- audit follow-ups ---------------------------------------------------------------------------------------------
test("two tabs or a double click on the same link show the same viewer",async t=>{
 const h=await harness(t);
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const link=new URL(h.link);
 const [first,second]=await Promise.all([1,2].map(()=>h.get(link.pathname+link.search,cookie)));
 assert.equal(first.status,303,first.text);
 assert.equal(second.status,303,second.text);
 assert.equal(first.headers.location,second.headers.location);
 assert.deepEqual(h.prepared,["https://docs.example"],"one browser session");
});

test("another member gets 404 for a ticket link and an unauthenticated visitor cannot tell a real site from a random id",async t=>{
 const h=await harness(t);
 const pending=await h.workspace.registered.activate(h.site.site_id,"redo");
 const ticket=new URL(pending.login_url);
 const bob=h.cookieOf(await h.signIn("bob",bobCode));
 assert.equal((await h.get(ticket.pathname+ticket.search,bob)).status,404);
 const real=await h.get("/native-login/site-add?site_id="+h.site.site_id+"&b=1");
 const random=await h.get("/native-login/site-add?site_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee&b=1");
 assert.equal(real.status,random.status);
 assert.equal(real.text.replaceAll(h.site.site_id,"ID"),random.text.replaceAll("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","ID"));
 const first=await h.get("/native-login/site-add?site_id="+h.site.site_id);
 const other=await h.get("/native-login/site-add?site_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
 assert.equal(first.status,other.status);
});

test("site_add and site_login never close another working session to make room",async t=>{
 const h=await mcp(t,{capacity:2});
 const first=await h.call("site_add",{origin:"https://second.example"});
 assert.equal(first.status,"OK");
 assert.equal(first.auth_state,"login_required");
 const third=await h.call("site_add",{origin:"https://third.example"});
 assert.equal(third.status,"OK");
 assert.equal(third.prepare_status,"LIMIT_EXCEEDED");
 assert.equal(new URL(third.login_url).origin,origin,"the link still works once room exists");
 const login=await h.call("site_login",{origin:"https://fourth.example"});
 assert.equal(login.status,"LIMIT_EXCEEDED");
 assert.match(login.site_id,uuidPattern,"the registration is reported even when sign-in could not be prepared");
 const listed=(await h.call("site_list")).sites;
 assert.equal(listed.find(site=>site.site_id===h.site.site_id).auth_state,"ready","the signed-in session stays open");
});

test("a site is one registration only for its exact canonical origin, and site_list shows the stable link",async t=>{
 const h=await mcp(t);
 const first=await h.call("site_login",{origin:"https://other.example"});
 assert.equal(first.status,"OK");
 for(const origin of ["other.example","https://other.example/path","https://OTHER.example/","https://user@other.example"])
  assert.equal((await h.call("site_add",{origin})).status,"INVALID_INPUT",origin);
 assert.equal(h.channel.registry.list("alice").filter(site=>site.origin==="https://other.example").length,1);
 const listed=(await h.call("site_list")).sites.find(site=>site.site_id===first.site_id);
 const link=new URL(listed.login_url);
 assert.equal(link.pathname,"/native-login/site-add");
 assert.equal(link.searchParams.get("site_id"),first.site_id);
 assert.equal(link.searchParams.get("request"),null);
});

test("the viewer keeps its controls in one slim top bar and the generic viewer still offers the sign-in tab choice there",()=>{
 const bar=html=>html.match(/<header id="bar">[\s\S]*?<\/header>/u)?.[0]||"";
 for(const html of [loginHtml,genericLoginHtml]){
  assert.match(bar(html),/id="return"/u,"Return control sits in the bar");
  assert.match(bar(html),/id="readiness"/u,"connection state sits in the bar");
  assert.doesNotMatch(bar(html),/id="screen"/u,"the target screen is not inside the bar");
 }
 assert.match(bar(genericLoginHtml),/Sign-in tab/u,"the generic viewer names its tab choice in the bar");
 assert.match(bar(genericLoginHtml),/id="tab-origin"/u);
});

test("both sign-in viewers identify themselves as DataRelay Reach with an inline logo, without external assets",()=>{
 const bar=html=>html.match(/<header id="bar">[\s\S]*?<\/header>/u)?.[0]||"";
 for(const html of [loginHtml,genericLoginHtml]){
  assert.match(html.match(/<title>([^<]*)<\/title>/u)?.[1]??"",/DataRelay Reach/u,"the tab title names DataRelay Reach");
  const brand=bar(html).match(/<span id="brand"[^>]*>[\s\S]*?<\/span>\s*<\/span>|<span id="brand"[^>]*>[\s\S]*?<\/svg>[\s\S]*?<\/span>/u)?.[0]||"";
  assert.match(brand,/<svg[^>]*role="img"[^>]*aria-label="DataRelay Reach logo"/u,"an inline, labelled logo");
  assert.match(brand,/DataRelay Reach/u,"the wordmark text is present");
  assert.doesNotMatch(brand,/https?:|<img|url\(/u,"the logo loads nothing external");
 }
});

test("a signed-in site hands the same browser to the person and back repeatedly, with sign-in, session and control reported apart",async t=>{
 const returns=[];
 let begins=0;
 const h=await mcp(t,{reauthenticate:async verify=>{begins++;returns.push(verify);return viewer(10+begins);}});
 const id=h.site.site_id;
 const listed=async()=>(await h.call("site_list")).sites.find(site=>site.site_id===id);
 const states=site=>[site.auth_state,site.session_state,site.control];
 assert.deepEqual(states(await listed()),["ready","open","ai"]);
 for(let round=1;round<=3;round++){
  const asked=await h.call("site_request_control",{site_id:id});
  assert.equal(asked.status,"OK","round "+round);
  assert.deepEqual(states(asked),["ready","open","human"],"still signed in, same session, now the person's");
  const link=new URL(asked.control_url);
  assert.equal(link.pathname,"/native-login/site-add");
  assert.equal(link.searchParams.get("site_id"),id,"the link opens this site's own viewer");
  assert.equal((await h.workspace.registered.activate(id)).login_url,viewer(10+round),"following the link reaches the one viewer");
  assert.equal(asked.login_url,undefined,"a hand-over is not a sign-in");
  assert.deepEqual(states(await listed()),["ready","open","human"]);
  const again=await h.call("site_request_control",{site_id:id});
  assert.equal(again.control_url,asked.control_url,"asking twice returns the same link");
  assert.equal(begins,round,"no second viewer");
  const blocked=await h.call("browser_snapshot",{site_id:id});
  assert.equal(blocked.status,"HUMAN_CONTROL","the AI cannot act while the person has control");
  assert.equal(blocked.control_url,asked.control_url);
  assert.equal(await returns[round-1](async()=>true),true,"the person returns control");
  assert.deepEqual(states(await listed()),["ready","open","ai"],"round "+round);
  assert.equal((await h.call("browser_snapshot",{site_id:id})).status,"OK","the AI resumes in the same session");
 }
});

test("a hand-over that cannot start leaves the site open and under AI control",async t=>{
 const h=await mcp(t,{reauthenticate:async()=>{throw Error("Native reauthentication unavailable");}});
 const id=h.site.site_id;
 const asked=await h.call("site_request_control",{site_id:id});
 assert.equal(asked.status,"BUSY");
 const site=(await h.call("site_list")).sites.find(entry=>entry.site_id===id);
 assert.deepEqual([site.auth_state,site.session_state,site.control],["ready","open","ai"],"nothing was closed or reset");
 assert.equal((await h.call("browser_snapshot",{site_id:id})).status,"OK");
});

test("a site with no open browser session is not given a second browser by a control request",async t=>{
 const h=await mcp(t);
 const added=await h.call("site_add",{origin:"https://other.example"});
 assert.equal(added.status,"OK");
 const asked=await h.call("site_request_control",{site_id:added.site_id});
 assert.equal(asked.status,"SESSION_REQUIRED");
 assert.equal(asked.control_url,undefined);
 const site=(await h.call("site_list")).sites.find(entry=>entry.site_id===added.site_id);
 assert.equal(site.session_state,"none");
});

test("the control link of a signed-in site opens the viewer during a hand-over and says signed in again after it returns",async t=>{
 const returns=[];
 const h=await mcp(t,{reauthenticate:async verify=>{returns.push(verify);return viewer(20+returns.length);}});
 const id=h.site.site_id;
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const asked=await h.call("site_request_control",{site_id:id});
 const link=new URL(asked.control_url);
 const during=await h.get(link.pathname+link.search,cookie);
 assert.equal(during.status,303,"the person is sent to the viewer, not told the site is signed in");
 assert.equal(during.headers.location,viewer(21));
 assert.equal(await returns[0](async()=>true),true);
 const after=await h.get(link.pathname+link.search,cookie);
 assert.equal(after.status,200);
 assert.match(after.text,/already signed in/iu);
});

test("auth_status gives the person the same stable sign-in link as site_login while a sign-in is pending",async t=>{
 const h=await mcp(t);
 const forced=await h.call("site_login",{site_id:h.site.site_id,force:true});
 assert.equal(forced.login_url,h.link);
 const status=await h.call("auth_status",{site_id:h.site.site_id});
 assert.notEqual(status.auth_state,"ready");
 assert.equal(status.login_url,h.link,"one link for one sign-in, not a request ticket");
});

test("site_login never hands the person a raw viewer address when a person must sign in",async t=>{
 const h=await mcp(t,{activate:()=>async()=>({status:"AUTH_REQUIRED",auth_state:"expired",session_state:"open",control:"human",login_url:viewer(5)})});
 const result=await h.call("site_login",{site_id:h.site.site_id});
 assert.equal(result.status,"AUTH_REQUIRED");
 assert.equal(result.login_url,h.link,"the stable link reaches the current viewer after the member sign-in");
 assert.doesNotMatch(result.login_url,/\/native-login\/[0-9a-f-]{36}\/$/u);
});

// A saved session that cannot be restored opens a viewer lease, and that lease address (/native-login/<uuid>/) dies with
// the viewer. Every AUTH_REQUIRED answer, whatever tool raised it, carries the one stable link instead.
for(const [name,args] of [
 ["browser_navigate",id=>({site_id:id,surface:"page",url:"https://docs.example/"})],
 ["browser_observe",id=>({site_id:id,view:"overview"})],
 ["browser_capture",id=>({site_id:id,kind:"viewport"})],
 ["site_login",id=>({site_id:id})],
 ["auth_status",id=>({site_id:id})],
 ["site_list",()=>({})]
]){
 test("a failed session restore never hands the person a raw viewer address ("+name+")",async t=>{
  const h=await mcp(t,{activate:()=>async()=>({status:"AUTH_REQUIRED",auth_state:"expired",session_state:"open",control:"human",login_url:viewer(5)})});
  const added=await h.call("site_add",{origin:"https://restored.example"});
  const id=added.site_id,stable=h.workspace.registered.loginLink(id);
  const result=await h.call(name,args(id));
  const links=name==="site_list"?result.sites.map(site=>site.login_url).filter(Boolean):[result.login_url];
  assert.ok(links.length>0,JSON.stringify(result));
  for(const link of links){
   assert.doesNotMatch(link,/\/native-login\/[0-9a-f-]{36}\/$/u,"no lease address in "+name);
   assert.match(link,/^https:\/\/service\.example\/native-login\/site-add\?site_id=[0-9a-f-]{36}$/u);
  }
  assert.ok(links.includes(stable)||name==="site_list","the link names the site's own sign-in: "+JSON.stringify(result));
 });
}

test("the stable sign-in link keeps working after the viewer it first opened has gone: it opens a fresh one",async t=>{
 const h=await harness(t);
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const link=new URL(h.link);
 const first=await h.get(link.pathname+link.search,cookie);
 assert.equal(first.status,303,first.text);
 assert.equal(first.headers.location,viewer(1));
 // The viewer ends (closed, expired or restart): its own address is dead, the stable link is not.
 assert.equal(await h.workspace.registered.close(h.site.site_id),true);
 const second=await h.get(link.pathname+link.search,cookie);
 assert.equal(second.status,303,second.text);
 assert.equal(second.headers.location,viewer(2),"a new viewer for the same site");
 assert.deepEqual(h.prepared,["https://docs.example","https://docs.example"]);
 // Another member never reaches it, with or without a session.
 assert.equal((await h.get(link.pathname+link.search,h.cookieOf(await h.signIn("bob",bobCode)))).status,404);
});

test("a sign-in link whose browser cannot be opened shows the same page and reports the step and a fixed cause word to the operator",async t=>{
 const events=[];
 const h=await harness(t,{diagnose:event=>events.push(event),prepare:async()=>{throw Error("Trusted Playwright allocator configuration required at https://docs.example/private?token=leak");}});
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const direct=new URL(h.link);
 const response=await h.get(direct.pathname+direct.search,cookie);
 assert.equal(response.status,400);
 assert.match(response.text,/Site could not be opened/u);
 assert.deepEqual(events,[{kind:"site_open_failed",stage:"binding",cause:"allocator_config"}]);
 assert.equal(JSON.stringify(events).includes("leak"),false);
});

test("a direct link opened during viewer startup waits for that connection's viewer",async t=>{
 const started=Promise.withResolvers(), release=Promise.withResolvers(), activated=Promise.withResolvers();
 let starts=0;
 const h=await harness(t,{prepare:async input=>{
  starts++;
  started.resolve();
  await release.promise;
  input.onViewer(viewer(21));
  return {dispose:async()=>{}};
 },onActivate:()=>{if(starts)activated.resolve();}});
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const link=new URL(h.link);
 const first=h.get(link.pathname+link.search,cookie);
 await started.promise;
 const second=h.get(link.pathname+link.search,cookie);
 await activated.promise;
 release.resolve();
 for(const result of await Promise.all([first,second])){
  assert.equal(result.status,303,result.text);
  assert.equal(result.headers.location,viewer(21));
 }
 assert.equal(starts,1);
});

test("a completed launch with no viewer refuses with a fixed reason and the direct link can start again",async t=>{
 let starts=0;
 const h=await harness(t,{prepare:async input=>{
   if(++starts===2)input.onViewer(viewer(22));
   return {dispose:async()=>{}};
 }});
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const link=new URL(h.link);
 const first=await h.get(link.pathname+link.search,cookie);
 assert.equal(first.status,409,first.text);
 assert.match(first.text,/VIEWER_UNAVAILABLE/u);
 const second=await h.get(link.pathname+link.search,cookie);
 assert.equal(second.status,303,second.text);
 assert.equal(second.headers.location,viewer(22));
});

test("a registered page id still routes after activating a second site and returning",async t=>{
 const h=await mcp(t);
 const id=h.site.site_id;
 const a=h.workspace.resolve(id,undefined,true).page;
 const second=await h.call("site_login",{origin:"https://second.example"});
 const pending=await h.workspace.registered.activate(second.site_id);
 const request=new URL(pending.login_url).searchParams.get("request");
 const opened=h.workspace.beginSite({connection:"grant",member:"alice",request,profile:{...h.channel.registry.select("alice",second.site_id).site,generic:true},
  prepare:()=>({browserControlAvailable:()=>true,dispose:async()=>{},ui:{snapshot:()=>({status:"OK",data:{}})}})});
 assert.equal(await opened.verify(),true);
 assert.equal((await h.call("site_login",{site_id:id})).auth_state,"ready");
 const result=await h.call("browser_snapshot",{page_id:a});
 assert.equal(result.status,"OK",JSON.stringify(result));
 assert.equal(result.page_id,a);
});

test("site status distinguishes a live binding with no usable page from AI readiness",async t=>{
 const h=await harness(t);
 const pending=await h.workspace.registered.activate(h.site.site_id);
 const request=new URL(pending.login_url).searchParams.get("request");
 let available=true;
 const opened=h.workspace.beginSite({connection:"grant",member:"alice",request,profile:{...h.site,generic:true},
  prepare:()=>({browserControlAvailable:()=>available,listPages:()=>available?[{id:"fixture-page",ui:{}}]:[],dispose:async()=>{}})});
 assert.equal(await opened.verify(),true);
 available=false;
 const current=h.workspace.registered.status(h.site.site_id);
 assert.equal(current.session_state,"unavailable");
 assert.equal(current.auth_state,"unavailable");
 assert.equal(h.workspace.authStatus(h.site.site_id).state,"unavailable");
});

test("C30 a sign-in link whose site does not answer says so, keeps the link usable and never blames the certificate",async t=>{
 const events=[];
 let answer=false;
 const h=await harness(t,{diagnose:event=>events.push(event),prepare:async input=>{
  if(!answer)throw Object.assign(Error("page.goto: Timeout 15000ms exceeded at https://docs.example/private?token=leak"),{name:"TimeoutError"});
  input.onViewer(viewer(31));
  return {dispose:async()=>{}};
 }});
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const direct=new URL(h.link);
 const response=await h.get(direct.pathname+direct.search,cookie);
 assert.equal(response.status,503,"a site that did not answer is a passing condition, not a bad request");
 assert.match(response.text,/did not answer/u);
 assert.doesNotMatch(response.text,/certificate/u);
 assert.match(response.text,/Try again/u);
 assert.equal(response.text.includes("leak"),false);
 assert.deepEqual(events,[{kind:"site_open_failed",stage:"binding",cause:"navigation_timeout"}]);
 answer=true;
 const again=await h.get(direct.pathname+direct.search,cookie);
 assert.equal(again.status,303,again.text);
 assert.equal(again.headers.location,viewer(31));
});

test("C30 each cause has its own plain sentence, and an unknown failure does not guess one",()=>{
 for(const cause of OPEN_FAILURE_CAUSES){
  const text=openFailureMessage(cause);
  assert.equal(typeof text,"string");
  assert.ok(text.length>20);
 }
 assert.match(openFailureMessage("navigation_certificate"),/certificate/u);
 assert.match(openFailureMessage("tls_untrusted"),/certificate/u);
 for(const cause of OPEN_FAILURE_CAUSES.filter(cause=>!["navigation_certificate","tls_untrusted"].includes(cause)))
  assert.doesNotMatch(openFailureMessage(cause),/certificate/u,cause);
});

test("C30 a saved sign-in whose site did not answer shows the plain sentence and a retry, not a bare status word",async t=>{
 let unreachable=true;
 const h=await harness(t,{onActivate:id=>unreachable?{status:"SITE_UNAVAILABLE",site_id:id,cause:"navigation_timeout",retryable:true}:undefined});
 const cookie=h.cookieOf(await h.signIn("alice",aliceCode));
 const direct=new URL(h.link);
 const response=await h.get(direct.pathname+direct.search,cookie);
 assert.equal(response.status,503,response.text);
 assert.match(response.text,/did not answer/u);
 assert.match(response.text,/saved sign-in is kept/u);
 assert.doesNotMatch(response.text,/SITE_UNAVAILABLE|certificate/u);
 assert.match(response.text,new RegExp("Try again"));
 assert.ok(response.text.includes("site_id="+h.site.site_id),"the retry is the same stable link");
 unreachable=false;
 const again=await h.get(direct.pathname+direct.search,cookie);
 assert.equal(again.status,303,again.text);
});

test("both viewers keep the address disclosure outside the origin and wrap narrow bars",()=>{
 for(const [html,id] of [[loginHtml,"target"],[genericLoginHtml,"tab-origin"]]){
  assert.match(html,new RegExp(`<span id="${id}" hidden></span>\\s*<button id="address-toggle" type="button" aria-controls="${id}" aria-expanded="false" hidden>Show full address</button>`,"u"));
 }
 assert.match(loginCss,/@media \(max-width: 560px\)\s*\{\s*#bar \{ flex-wrap: wrap/u);
 assert.match(loginCss,/#return \{[^}]*flex: none;[^}]*min-height: 44px/u);
 assert.match(loginCss,/overflow-wrap: anywhere;\s*display: -webkit-box;[^}]*-webkit-line-clamp: 2/u);
});
