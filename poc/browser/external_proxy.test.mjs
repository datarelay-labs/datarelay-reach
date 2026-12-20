import assert from "node:assert/strict";
import http from "node:http";
import {once} from "node:events";
import {test} from "node:test";
import {openExternalProxy,parseProxyArguments} from "./external_proxy.mjs";
import {openNativeTunnelProxy} from "./native_tunnel_proxy.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const secret={username:"isoc",password:"s3cret-token_value"};

// A stand-in for the Core's proxy: it answers the denial question the way the Rust proxy does.
async function fakeProxy(handler){
  const requests=[];
  const server=http.createServer((req,res)=>{
    requests.push({method:req.method,url:req.url,authorization:req.headers["proxy-authorization"]});
    handler(req,res);
  });
  server.listen(0,"127.0.0.1");
  await once(server,"listening");
  return {port:server.address().port,requests,close:()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));}};
}
const answers=(denied)=>(req,res)=>{
  if(req.headers["proxy-authorization"]!=="Basic "+Buffer.from("isoc:"+secret.password).toString("base64"))
    return res.writeHead(407,{"proxy-authenticate":'Basic realm="ISOC"'}).end();
  res.writeHead(200,{"x-isoc-denied":denied.has(req.url.slice("/isoc/denied/".length))?"1":"0"}).end();
};

test("the browser gets the same flags and challenge answer from the Core's proxy as from the in-process proxy",async()=>{
  const pin="sha256//"+(await createRelayCertificate()).pin;
  const local=await openNativeTunnelProxy({publicContext:true});
  const remote=openExternalProxy({...secret,port:local.proxy.server.split(":")[2]*1,publicContext:true});
  try{
    assert.deepEqual(remote.args,local.args,"a public context");
    assert.deepEqual(remote.proxy,{server:local.proxy.server,username:"isoc",password:secret.password});
    const challenge={source:"Proxy",realm:"ISOC",origin:local.proxy.server};
    assert.deepEqual(remote.challengeCredentials(challenge),{response:"ProvideCredentials",...secret});
    for(const refused of [{...challenge,source:"Server"},{...challenge,realm:"other"},{...challenge,origin:"http://127.0.0.1:1"},
      {...challenge,origin:"http://user:pw@"+local.proxy.server.slice(7)},{source:"Proxy",realm:"ISOC"}])
      assert.deepEqual(remote.challengeCredentials(refused),{response:"CancelAuth"},JSON.stringify(refused));
  }finally{await local.close();await remote.close();}
  const origin="https://127.0.0.1:9443";
  const registered=await openNativeTunnelProxy({origin,pin,connectAddress:"127.0.0.1"});
  try{
    const external=openExternalProxy({...secret,port:9,origin,pin,nativeCertificateException:true});
    assert.deepEqual(external.args,registered.args,"a registered site pins the browser's certificate exception");
    assert.equal("destinationDenied" in external,false,"only a public context asks");
    const ca=openExternalProxy({...secret,port:9,origin,pin,nativeCertificateException:false});
    assert.equal(ca.args.some(arg=>arg.startsWith("--ignore-certificate-errors-spki-list")),false);
  }finally{await registered.close();}
});

test("the proxy's answer is the verdict and an unanswered question is never a verdict",async()=>{
  const proxy=await fakeProxy(answers(new Set(["denied.test:443","[::1]:443".replace(/[[\]]/gu,"")])));
  const external=openExternalProxy({...secret,port:proxy.port,publicContext:true});
  try{
    assert.equal(await external.destinationDenied(new URL("https://denied.test/")),true);
    assert.equal(await external.destinationDenied(new URL("https://denied.test./x")),true,"the trailing dot is the same name");
    assert.equal(await external.destinationDenied(new URL("https://fine.test/")),false);
    assert.equal(await external.destinationDenied(new URL("https://[::1]/")),true,"brackets are not part of the name");
    assert.deepEqual(proxy.requests.map(({method,url})=>[method,url]).slice(0,2),
      [["GET","/isoc/denied/denied.test:443"],["GET","/isoc/denied/denied.test:443"]]);
    assert.ok(proxy.requests.every(request=>request.authorization.startsWith("Basic ")));
    const http80=await external.destinationDenied(new URL("http://fine.test/"));
    assert.equal(http80,false);
    assert.equal(proxy.requests.at(-1).url,"/isoc/denied/fine.test:80");
  }finally{await external.close();await proxy.close();}
  const wrong=await fakeProxy(answers(new Set(["denied.test:443"])));
  const bad=openExternalProxy({username:"isoc",password:"another-secret",port:wrong.port,publicContext:true});
  try{assert.equal(await bad.destinationDenied(new URL("https://denied.test/")),false,"a refused credential is not a denial");}
  finally{await bad.close();await wrong.close();}
  const gone=await fakeProxy(()=>{});
  const port=gone.port;
  await gone.close();
  const unreachable=openExternalProxy({...secret,port,publicContext:true});
  assert.equal(await unreachable.destinationDenied(new URL("https://denied.test/")),false);
  await unreachable.close();
});

test("settleDenials waits for every question in flight and close cancels them",async()=>{
  const release=[];
  const proxy=await fakeProxy((req,res)=>{release.push(()=>answers(new Set(["slow.test:443"]))(req,res));});
  const external=openExternalProxy({...secret,port:proxy.port,publicContext:true});
  try{
    const verdict=external.destinationDenied(new URL("https://slow.test/"));
    let settled=false;
    const settling=external.settleDenials().then(()=>{settled=true;});
    await new Promise(resolve=>setTimeout(resolve,80));
    assert.equal(settled,false,"the question has not been answered");
    assert.equal(release.length,1);
    release[0]();
    await settling;
    assert.equal(await verdict,true);
    assert.equal(settled,true);
    await external.settleDenials();
    const pending=external.destinationDenied(new URL("https://slow.test/"));
    await new Promise(resolve=>setTimeout(resolve,50));
    await external.close();
    assert.equal(await pending,false,"closing cancels the question");
    assert.equal(await external.destinationDenied(new URL("https://slow.test/")),false,"a closed proxy asks nothing");
    assert.equal(proxy.requests.length,2);
  }finally{await proxy.close();}
});

test("a proxy description needs a valid port and credentials",()=>{
  for(const bad of [{port:0},{port:70000},{port:"80"},{port:1.5},{username:""},{password:""},{username:"a:b"},{password:"x\ny"},{password:"x".repeat(257)}])
    assert.throws(()=>openExternalProxy({...secret,port:8080,publicContext:true,...bad}),/Invalid proxy/u,JSON.stringify(bad));
});

test("the worker accepts only an exact proxy description from the Core",()=>{
  assert.equal(parseProxyArguments(undefined),null,"no proxy means the worker runs its own");
  const good={port:8080,username:"isoc",password:"s3cret-token_value"};
  assert.deepEqual(parseProxyArguments(good),good);
  assert.ok(Object.isFrozen(parseProxyArguments(good)));
  for(const bad of [null,"proxy",[],{},{...good,extra:1},{port:8080,username:"isoc"},{...good,port:0},{...good,port:65536},{...good,port:"80"},
    {...good,username:""},{...good,username:"a:b"},{...good,password:"x\ny"},{...good,password:"x".repeat(257)},{...good,username:"u".repeat(65)}])
    assert.equal(parseProxyArguments(bad),false,JSON.stringify(bad));
});
