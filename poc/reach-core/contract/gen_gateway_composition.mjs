import {IncomingMessage, ServerResponse} from "node:http";
import {PassThrough} from "node:stream";
import {createHash, X509Certificate} from "node:crypto";
import {readFileSync, writeFileSync} from "node:fs";
import {createRequire} from "node:module";
import {pathToFileURL} from "node:url";
import {createOwnerChannel} from "../../mcp/owner_channel.mjs";
import {createDesktopLogin} from "../../mcp/desktop_login.mjs";
import {createMemberChannel, hashInvitation} from "../../mcp/member_channel.mjs";
import {createNativeHumanChannel} from "../../mcp/native_human_channel.mjs";
import {nativeSiteEndState} from "../../mcp/browser_workspace.mjs";
import {bindingReadiness} from "../../mcp/native_login_ready.mjs";

const express = createRequire(new URL("../../mcp/package.json", import.meta.url))("express");
const origin = "https://gateway.example.test";
const ownerSecret = "synthetic-owner-secret".repeat(2);
const invitation = "synthetic-member-invitation".repeat(2);
const password = "synthetic-remote-password";
const pin = "sha256//" + Buffer.alloc(32, 7).toString("base64");
const id = "11111111-2222-3333-4444-555555555555";
const request = "22222222-3333-4444-5555-666666666666";
const viewer = origin + "/native-login/" + id + "/";
const memberPath = "/native-login/member/session";
const selected = ["cache-control", "referrer-policy", "x-content-type-options", "content-security-policy", "x-frame-options", "content-type", "location", "vary", "x-isoc-login-load", "x-isoc-login-retry"];
const normalize = text => text.replace(/[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/gu,"<opaque>");

function recorder(app) {
  const rows = {};
  return {rows, async call(name, path, {cookie, body, headers = {}} = {}) {
    const req = new IncomingMessage(new PassThrough());
    req.method = body === undefined ? "GET" : "POST";
    req.url = path;
    req.headers = {...(cookie ? {cookie} : {}), ...headers};
    if (body !== undefined) {
      const bytes = Buffer.from(body);
      req.headers = {origin, "content-type":"application/x-www-form-urlencoded","content-length":bytes.length,...req.headers};
      req.push(bytes);
      req.push(null);
    }
    const reply = await new Promise(resolve => {
      const res = new ServerResponse(req);
      res.end = body => resolve({status:res.statusCode, headers:res.getHeaders(), body:body?.toString() ?? ""});
      app.handle(req,res);
    });
    for (const secret of [ownerSecret, invitation, password, pin]) {
      if (JSON.stringify(reply).includes(secret)) throw Error("unexpected private data in response");
    }
    rows[name] = {status:reply.status,
      headers:Object.fromEntries(selected.filter(key => reply.headers[key] !== undefined).map(key => [key,normalize(String(reply.headers[key]))])),
      cookies:[reply.headers["set-cookie"] ?? []].flat().map(normalize),
      body:normalize(reply.body)};
    return reply;
  }};
}

const cookieOf = response => [response.headers["set-cookie"]].flat()[0]?.split(";")[0];

async function ownerRows() {
  let now = 1000;
  const channel = createOwnerChannel({origin,secret:ownerSecret,target:{origin:"https://app.example.test",pin,account:"account"},loginTtlMs:60_000,sessionTtlMs:60_000,consoleTtlMs:5000,maxFailures:2,lockoutMs:1000,clock:()=>now});
  const app = express();
  app.use("/native-login",channel.router);
  const {rows,call} = recorder(app);
  const path = "/native-login/owner/";
  const good = "secret=" + ownerSecret;
  await call("anonymous",path);
  await call("cross_origin",path+"session",{body:good,headers:{origin:"https://other.example.test"}});
  await call("failure_one",path+"session",{body:"secret=wrong"});
  await call("failure_two",path+"session",{body:"secret=wrong"});
  await call("locked",path+"session",{body:good});
  now += 1001;
  await call("parser_failure",path+"session",{body:good+"&extra=1"});
  const cookie = cookieOf(await call("signed_in",path+"session",{body:good}));
  const controller = new AbortController();
  await channel.publishLogin({owner:"owner",url:viewer,signal:controller.signal});
  await call("foreign_console",path,{cookie:"__Host-isoc_owner="+"A".repeat(43)});
  await call("pending",path,{cookie});
  controller.abort();
  await call("cancelled",path,{cookie});
  await call("logout",path+"logout",{body:"",cookie});
  await call("logged_out",path,{cookie});
  channel.close();
  await call("closed",path,{cookie});
  return rows;
}

async function desktopRows() {
  const target = {alias:"Office <desk>"};
  const desktop = createDesktopLogin({origin,clock:()=>1000,targets:{fingerprintPrefix:()=>"0123456789ab"},manager:{
    beginLogin:async()=>({status:"AUTH_REQUIRED"}),state:()=>({state:"auth_required"}),
    submitCredentials:async (member,_target,value)=>{
      if (member !== "alice" || value.username !== "human" || value.password !== password) throw Error("wrong handoff");
      return {status:"ACTIVE"};
    },
  }});
  const member = createMemberChannel({origin,members:["alice","bobby"].map(id=>({id,codeHash:hashInvitation(invitation+id)})),
    dpPolicy:{validate:async()=>null},maxSessions:4,desktopLogin:desktop,loginTtlMs:60_000,memberIdleTtlMs:60_000,clock:()=>1000});
  const app = express();
  app.use("/native-login",member.router);
  app.use("/native-login/desktop",member.desktopLoginRouter);
  const cookie = name => recorder(app).call(name,memberPath,{body:"member="+name+"&code="+invitation+name}).then(cookieOf);
  const alice = await cookie("alice"), otherAlice = await cookie("alice"), bobby = await cookie("bobby");
  const {rows,call} = recorder(app);
  const path = new URL((await desktop.issue("alice",target)).login_url).pathname;
  await call("bounce",path);
  await call("sign_in_form",path+"?b=1");
  await call("foreign",path,{cookie:bobby});
  const csrf = (await call("credentials",path,{cookie:alice})).body.match(/name="csrf" value="([^"]+)"/u)[1];
  const body = new URLSearchParams({csrf,username:"human",password}).toString();
  const post = {"sec-fetch-site":"same-origin",origin:"null"};
  await call("foreign_console",path,{cookie:otherAlice,body,headers:post});
  await call("bad_form",path,{cookie:alice,body:body+"&password=duplicate",headers:post});
  await call("submitted",path,{cookie:alice,body,headers:post});
  await call("replayed",path,{cookie:alice,body,headers:post});
  return rows;
}

async function siteRows() {
  const app = express();
  const record = {site_id:id,origin:"https://app.example.test",alias:"Example <app>"};
  let consumed = false;
  const channel = createMemberChannel({origin,members:["alice","bobby"].map(id=>({id,codeHash:hashInvitation(invitation+id)})),
    dpPolicy:{validate:async()=>null,validateSite:async()=>null},siteConsentEnabled:true,
    maxSessions:4,loginTtlMs:60_000,memberIdleTtlMs:60_000,clock:()=>1000});
  app.use("/native-login",channel.router);
  app.use("/native-login/site-add",channel.siteConsent({registry:{
    select:member=>({site:member==="alice"?record:null}),prepare:async site=>site,
  },sites:{
    ticket:(member,token)=>member==="alice"&&token===request&&!consumed?record:null,
    activate:async(_member,_site,scope)=>scope?{status:"SITE_UNAVAILABLE",cause:"navigation_timeout"}:{status:"OK",login_url:consumed?viewer:origin+"/native-login/site-add?request="+request},
    begin(_member,_request,_profile,prepare) {
      consumed = true;
      prepare({onViewer:()=>{}});
      return {binding:Promise.resolve({}),restoration:Promise.resolve(false)};
    },
  },prepare:({onViewer})=>onViewer(viewer,new AbortController().signal)}));
  const signIn = member => recorder(app).call(member,memberPath,{body:"member="+member+"&code="+invitation+member}).then(cookieOf);
  const alice = await signIn("alice"), bobby = await signIn("bobby");
  const {rows,call} = recorder(app);
  const path = "/native-login/site-add";
  await call("bounce",path+"?request="+request);
  await call("sign_in_form",path+"?request="+request+"&b=1");
  await call("foreign",path+"?request="+request,{cookie:bobby});
  await call("foreign_site",path+"?site_id="+id,{cookie:bobby});
  await call("transient",path+"?site_id="+id+"&workspace="+request,{cookie:alice});
  await call("opened",path+"?site_id="+id,{cookie:alice});
  await call("reused",path+"?site_id="+id,{cookie:alice});
  await call("consumed",path+"?request="+request,{cookie:alice});
  await call("legacy_post",path,{cookie:alice,body:"action=activate&site_id="+id});
  await call("cross_origin",path,{cookie:alice,body:"action=activate&site_id="+id,headers:{origin:"null"}});
  return rows;
}

async function viewerRows() {
  const controller = new AbortController();
  const human = createNativeHumanChannel({origin,authorizeOwner:async req=>req.headers.cookie==="trusted-console"?"owner":null});
  const lease = human.attach({owner:"owner",driver:{signal:controller.signal,live:()=>!controller.signal.aborted,
    readiness:async()=>false,loadIssue:()=>"retry:3",input:async()=>({status:422}),end:()=>controller.abort()}});
  const app = express();
  app.use("/native-login",human.router);
  const {rows,call} = recorder(app);
  const path = "/native-login/" + lease.id;
  const cookie = "trusted-console";
  await call("foreign",path+"/ready");
  await call("not_ready",path+"/ready",{cookie});
  await call("cross_site",path+"/ready",{cookie,headers:{"sec-fetch-site":"cross-site"}});
  await call("missing_origin",path+"/input",{cookie,body:"{}",headers:{origin:"null","content-type":"application/json"}});
  await call("invalid_body",path+"/input",{cookie,body:"false",headers:{"content-type":"application/json"}});
  await call("status_forwarded",path+"/input",{cookie,body:"{}",headers:{"content-type":"application/json"}});
  await human.close();
  await call("closed",path+"/ready",{cookie});
  return rows;
}

export async function gatewayCompositionVectors() {
  const cert = new X509Certificate(readFileSync(new URL("netproxy/leaf.pem",import.meta.url)));
  const proof = [{}, {authenticated:false}, {authenticated:true}, {authenticated:true,current_user_read:true}, {binding_invalid:true,authenticated:true,current_user_read:true}];
  return JSON.stringify({owner:await ownerRows(),viewer:await viewerRows(),desktop:await desktopRows(),site:await siteRows(),
    readiness:await Promise.all(proof.map(async status=>[status,await bindingReadiness({proof:{status:async()=>status}})])),
    end:["expired","UPSTREAM_EXPIRED","UPSTREAM_SIGNED_OUT","idle","revoked","other"].map(reason=>[reason,nativeSiteEndState(reason)]),
    tls:{pin:"sha256//"+createHash("sha256").update(cert.publicKey.export({type:"spki",format:"der"})).digest("base64"),
      not_before_ms:Date.parse(cert.validFrom),not_after_ms:Date.parse(cert.validTo)}},null,2)+"\n";
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const bytes = await gatewayCompositionVectors();
  if (process.argv.includes("--write")) writeFileSync(new URL("gateway_composition.vectors.json",import.meta.url),bytes);
  else process.stdout.write(bytes);
}
