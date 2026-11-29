// Synthetic loopback-only browser lifecycle experiment.
// Never uses a DP, real user credentials, cookie export, or a product session.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { randomUUID } from "node:crypto";
import { chromium } from "playwright";

function fixture() {
  const sessions = new Map();
  const settings = new Map([["A", 10], ["B", 20]]);
  const roles = new Map([["adminA", {role:"admin",tenant:"A"}],
                         ["readerA", {role:"reader",tenant:"A"}],
                         ["readerB", {role:"reader",tenant:"B"}]]);
  const server = http.createServer((req,res)=>{
    const u = new URL(req.url, "http://127.0.0.1");
    const respond = (code, value, headers={})=>{
      res.writeHead(code,{"Content-Type":"application/json","Cache-Control":"no-store",...headers});
      res.end(JSON.stringify(value));
    };
    // Session grant is a synthetic fixture action, not a production login implementation.
    if(req.method==="POST" && u.pathname==="/fixture/session") {
      const role=roles.get(u.searchParams.get("profile"));
      if(!role) return respond(400,{});
      const id=randomUUID();
      sessions.set(id,{...role});
      return respond(200,{ok:true},{"Set-Cookie":"fixture_sid="+id+"; HttpOnly; SameSite=Strict; Path=/"});
    }
    if(req.method==="GET" && u.pathname==="/") {
      res.writeHead(200,{"Content-Type":"text/html"});
      return res.end("<!doctype html><title>Isolated test fixture</title><p>Synthetic browser session test</p>");
    }
    const id=(req.headers.cookie||"").match(/(?:^|; )fixture_sid=([^;]+)/)?.[1];
    const session=sessions.get(id);
    if(req.method==="GET" && u.pathname==="/fixture/status")
      return respond(200,{authenticated:!!session});
    if(!session) return respond(401,{error:"unauthenticated"});
    if(req.method==="POST" && u.pathname==="/fixture/logout") {
      sessions.delete(id);
      return respond(200,{ok:true},{"Set-Cookie":"fixture_sid=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"});
    }
    if(req.method==="POST" && u.pathname==="/fixture/expire") {
      sessions.delete(id);
      return respond(200,{ok:true});
    }
    if(u.pathname==="/fixture/setting") {
      const tenant=u.searchParams.get("tenant");
      if(tenant!==session.tenant) return respond(403,{error:"scope"});
      if(req.method==="GET") return respond(200,{value:settings.get(tenant)});
      if(req.method==="POST") {
        if(session.role!=="admin") return respond(403,{error:"role"});
        const v=Number(u.searchParams.get("value"));
        if(!Number.isInteger(v)) return respond(400,{});
        settings.set(tenant,v);
        return respond(200,{ok:true});
      }
    }
    return respond(404,{});
  });
  return {server,settings,sessions};
}

test("independent Chromium contexts preserve synthetic native role/scope and session lifecycle", {timeout:30000}, async()=>{
  const f=fixture();
  let browser;
  try {
    await new Promise((ok,fail)=>{f.server.once("error",fail);f.server.listen(0,"127.0.0.1",ok)});
    const origin="http://127.0.0.1:"+f.server.address().port;
    browser=await chromium.launch({headless:true,chromiumSandbox:true,args:["--no-proxy-server"]});
    async function context() {
      const c=await browser.newContext({serviceWorkers:"block",acceptDownloads:false});
      await c.route("**/*",r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
      await c.routeWebSocket("**/*",ws=>ws.close());
      const p=await c.newPage();
      await p.goto(origin);
      return {c,p};
    }
    async function request(p,path,method="GET") {
      return p.evaluate(async ({path,method})=>{
        const r=await fetch(path,{method,credentials:"same-origin",redirect:"error"});
        return {status:r.status,body:await r.json()};
      },{path,method});
    }
    const a=await context(), r=await context(), b=await context();
    assert.equal((await request(a.p,"/fixture/status")).body.authenticated,false);
    assert.equal((await request(a.p,"/fixture/setting?tenant=A")).status,401);
    for(const [x,profile] of [[a,"adminA"],[r,"readerA"],[b,"readerB"]])
      assert.equal((await request(x.p,"/fixture/session?profile="+profile,"POST")).status,200);
    assert.equal((await request(a.p,"/fixture/setting?tenant=A")).body.value,10);
    assert.equal((await request(r.p,"/fixture/setting?tenant=A")).body.value,10);
    assert.equal((await request(a.p,"/fixture/setting?tenant=A&value=11","POST")).status,200);
    assert.equal((await request(r.p,"/fixture/setting?tenant=A")).body.value,11);
    assert.equal((await request(r.p,"/fixture/setting?tenant=A&value=999","POST")).status,403);
    assert.equal(f.settings.get("A"),11);
    assert.equal((await request(b.p,"/fixture/setting?tenant=A")).status,403);
    assert.equal((await request(a.p,"/fixture/setting?tenant=B")).status,403);
    assert.equal((await request(b.p,"/fixture/setting?tenant=B")).body.value,20);
    assert.equal((await request(a.p,"/fixture/setting?tenant=A&value=10","POST")).status,200);
    assert.equal(f.settings.get("A"),10);
    assert.equal((await request(a.p,"/fixture/logout","POST")).status,200);
    assert.equal((await request(a.p,"/fixture/status")).body.authenticated,false);
    assert.equal((await request(a.p,"/fixture/setting?tenant=A")).status,401);
    assert.equal((await request(r.p,"/fixture/status")).body.authenticated,true);
    assert.equal((await request(r.p,"/fixture/expire","POST")).status,200);
    assert.equal((await request(r.p,"/fixture/setting?tenant=A")).status,401);
    await b.c.close();
    const fresh=await context();
    assert.equal((await request(fresh.p,"/fixture/status")).body.authenticated,false);
    assert.equal((await request(fresh.p,"/fixture/setting?tenant=B")).status,401);
    assert.equal(f.settings.get("A"),10);
    assert.equal(f.settings.get("B"),20);
    // Discard only synthetic fixture state; no real-session claims.
    f.sessions.clear();
  } finally {
    if(browser) await browser.close();
    await new Promise(ok=>f.server.close(ok));
  }
});
