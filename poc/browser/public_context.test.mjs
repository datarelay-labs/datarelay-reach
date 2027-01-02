import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {Duplex,PassThrough,Readable} from "node:stream";
import {test} from "node:test";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {openNativeTunnelProxy} from "./native_tunnel_proxy.mjs";
import {publicWebUrl} from "./same_site.mjs";

test("PC1 public URL syntax and all-answer destination admission",async()=>{
 const denied=["10.0.0.1","172.16.0.1","192.168.0.1","127.0.0.1","169.254.1.2","169.254.169.254",
   "100.64.0.1","224.0.0.1","240.0.0.1","192.0.2.1","::1","fe80::1","fc00::1","ff02::1",
   "::ffff:10.0.0.1","64:ff9b::a00:1","64:ff9b:1::a00:1"];
 const options={publicContext:true};
 for(const address of denied){
   const policy=createDpTargetPolicy({resolve:async()=>["8.8.8.8",address]});
   await assert.rejects(policy.resolveDestination("mixed.example",options),{code:"DP_ADDRESS_FORBIDDEN"});
   await assert.rejects(policy.resolveDestination(address,options),{code:"DP_ADDRESS_FORBIDDEN"});
 }
 const policy=createDpTargetPolicy({resolve:async()=>["2606:4700:4700::1111","8.8.8.8"]});
 assert.equal(await policy.resolveDestination("dual.example",options),"2606:4700:4700::1111");
 assert.equal(await policy.resolveDestination("8.8.8.8",options),"8.8.8.8");
 // What the operator allows of the private ranges is for registered applications: the public context reaches none of it,
 // neither directly nor embedded in a translated address.
 for(const address of ["10.1.2.3","64:ff9b::a00:1"])
   await assert.rejects(createDpTargetPolicy({allowCidrs:["10.0.0.0/8"]}).resolveDestination(address,options),{code:"DP_ADDRESS_FORBIDDEN"});
 assert.equal(await createDpTargetPolicy({allowCidrs:["10.0.0.0/8"]}).resolveDestination("10.1.2.3",{...options,publicContext:false}),"10.1.2.3");
 for(const url of ["http://PUBLIC.example:80","https://public.example:443","http://public.example:8080","http://public.example:65535","http://public.example./"])
   assert.ok(publicWebUrl(url),url);
 assert.equal(publicWebUrl("https://BÜCHER.example/").hostname,"xn--bcher-kva.example");
 for(const url of ["http://user:secret@public.example","http://@public.example","https://public.example:65536",
   "https://public.example:0","file:///tmp/test","ftp://public.example","//public.example","https:///public.example"])
   assert.equal(publicWebUrl(url),null,url);
});

test("PC1 CONNECT uses the validated numeric address and keeps registered admission",async t=>{
 let server;
 t.mock.method(http.Server.prototype,"listen",function(_port,_host,callback){
   server=this;
   callback();
 });
 t.mock.method(http.Server.prototype,"address",()=>({port:40000}));
 t.mock.method(http.Server.prototype,"close",function(callback){callback();});
 const dials=[];
 const socket=()=>new Duplex({read(){},write(_chunk,_encoding,callback){callback();}});
 t.mock.method(net,"createConnection",options=>{
   dials.push(options);
   return socket();
 });
 let lookups=0;
 const preflight=t.mock.method(tls,"connect",()=>assert.fail("unexpected TLS preflight"));
 const pin="sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
 const resolveDestination=async()=>++lookups===1?"8.8.8.8":"2606:4700:4700::1111";
 const open=options=>openNativeTunnelProxy({origin:"https://app.example",pin,connectAddress:"127.0.0.1",resolveDestination,...options});
 async function connect(proxy,url){
   const authorization="Basic "+Buffer.from(proxy.proxy.username+":"+proxy.proxy.password).toString("base64");
   const client=socket();
   const handler=server.listeners("connect")[0];
   try{await handler({headers:{"proxy-authorization":authorization},url},client,Buffer.alloc(0));}
   finally{client.destroy();}
 }
 const publicProxy=await open({publicContext:true});
 try{
   assert.ok(!publicProxy.args.some(arg=>arg.includes("ignore-certificate-errors")));
   const challenge={source:"Proxy",origin:publicProxy.proxy.server+"/",realm:"ISOC"};
   assert.equal(publicProxy.challengeCredentials(challenge).response,"ProvideCredentials");
   for(const invalid of [{...challenge,source:"Server"},{...challenge,origin:"https://app.example"},
     {...challenge,realm:"Other"}])
     assert.deepEqual(publicProxy.challengeCredentials(invalid),{response:"CancelAuth"});
   await connect(publicProxy,"app.example:443");
   assert.equal(lookups,1);
   assert.deepEqual(dials.map(({host,port})=>[host,port]),[["8.8.8.8",443]]);
   await connect(publicProxy,"app.example:8080");
   assert.equal(lookups,2);
   assert.deepEqual(dials.map(({host,port})=>[host,port]),[["8.8.8.8",443],["2606:4700:4700::1111",8080]]);
   await connect(publicProxy,"app.example:80");
   assert.equal(dials.at(-1).port,80);
   for(const port of [0,65536])await connect(publicProxy,"app.example:"+port);
   assert.equal(dials.length,3);
   assert.equal(preflight.mock.callCount(),0);
 }finally{await publicProxy.close();}
 const registered=await open({});
 try{
   assert.ok(registered.args.some(arg=>arg.endsWith(pin.slice(8))));
   await connect(registered,"other.example:8080");
   assert.equal(lookups,3);
   assert.equal(dials.length,3);
 }finally{await registered.close();}
 const standard=await openNativeTunnelProxy({publicContext:true});
 try{
   await connect(standard,"127.0.0.1:8080");
   assert.equal(dials.length,3);
   assert.equal(standard.destinationDenied(new URL("http://127.0.0.1:8080")),true);
 }finally{await standard.close();}
});


test("PC1 HTTP forwards only to the checked address and removes proxy credentials",async t=>{
 let server,forwarded;
 t.mock.method(http.Server.prototype,"listen",function(_port,_host,callback){
   server=this;
   callback();
 });
 t.mock.method(http.Server.prototype,"address",()=>({port:40001}));
 t.mock.method(http.Server.prototype,"close",function(callback){callback();});
 t.mock.method(http,"request",options=>{
   forwarded=options;
   return new PassThrough();
 });
 const lookups=[];
 const proxy=await openNativeTunnelProxy({publicContext:true,resolveDestination:async(host,options)=>{
   lookups.push([host,options]);
   if(host==="blocked.example")throw Error("refused");
   return "8.8.8.8";
 }});
 const send=async(url,auth)=>{
   const req=Readable.from([]);
   Object.assign(req,{url,headers:{host:"wrong.example","proxy-authorization":auth,connection:"X-Proxy-Test","x-proxy-test":"private"},
     method:"GET"});
   const res=new PassThrough();
   res.writeHead=status=>{res.statusCode=status;return res;};
   await server.listeners("request")[0](req,res);
   res.destroy();
   return res.statusCode;
 };
 try{
   const auth="Basic "+Buffer.from(proxy.proxy.username+":"+proxy.proxy.password).toString("base64");
   assert.equal(await send("http://plain.example:8080/a?x=1","Basic eA=="),407);
   assert.equal(lookups.length,0);
   await send("http://plain.example:8080/a?x=1",auth);
   assert.deepEqual(lookups,[["plain.example",{publicContext:true,all:true}]]);
   assert.deepEqual(forwarded,{host:"8.8.8.8",port:8080,path:"/a?x=1",method:"GET",agent:false,headers:{host:"plain.example:8080"}});
   assert.equal(await send("http://blocked.example/",auth),403);
   assert.equal(await send("http://user:secret@plain.example/",auth),403);
   assert.equal(lookups.length,2);
 }finally{await proxy.close();}
});

test("PC1 dual-stack CONNECT supplies only the validated addresses to TCP fallback",async t=>{
 let server,dial;
 t.mock.method(http.Server.prototype,"listen",function(_port,_host,callback){server=this;callback();});
 t.mock.method(http.Server.prototype,"address",()=>({port:40000}));
 t.mock.method(http.Server.prototype,"close",function(callback){callback();});
 const socket=()=>new Duplex({read(){},write(_chunk,_encoding,callback){callback();}});
 t.mock.method(net,"createConnection",options=>{dial=options;return socket();});
 const policy=createDpTargetPolicy({resolve:async()=>["2606:4700:4700::1111","8.8.8.8"]});
 const proxy=await openNativeTunnelProxy({publicContext:true,resolveDestination:policy.resolveDestination});
 const client=socket();
 try{
   const authorization="Basic "+Buffer.from(proxy.proxy.username+":"+proxy.proxy.password).toString("base64");
   await server.listeners("connect")[0]({url:"dual.example:443",headers:{"proxy-authorization":authorization}},
     client,Buffer.alloc(0));
   assert.equal(dial.autoSelectFamily,true);
   dial.lookup(dial.host,{all:true},(error,addresses)=>{
     assert.ifError(error);
     assert.deepEqual(addresses,[{address:"2606:4700:4700::1111",family:6},{address:"8.8.8.8",family:4}]);
   });
 }finally{client.destroy();await proxy.close();}
});
