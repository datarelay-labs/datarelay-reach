import https from "node:https";
import {createHash,randomBytes} from "node:crypto";
import express from "../mcp/node_modules/express/index.js";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

const png1=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==","base64");
const revisions={
 a:{start:"/inventory",base:"/api/inventory",reports:"/reports",title:"Inventory",asset:"app-a",
    l:{filter:"Filter",stock:"In stock only",sort:"Sort by",refresh:"Refresh",archive:"Archive item",details:"Details",later:"Schedule",ping:"Ping partner",
       overview:"Overview",history:"History",reports:"Reports",home:"Home"}},
 b:{start:"/catalog",base:"/api/v2/stock",reports:"/docs",title:"Catalog",asset:"bundle-b",
    l:{filter:"Search stock",stock:"Only available",sort:"Order",refresh:"Reload list",archive:"Retire entry",details:"More",later:"Later",ping:"Contact partner",
       overview:"Summary",history:"Log",reports:"Documents",home:"Start"}}
};

const fixturePassword="fixture-password",fixtureMfa="314159";
const fixtureFederatedCode="fixture-confirmed";
const fixtureCookie={secure:true,httpOnly:true,sameSite:"strict",path:"/"};

export async function startApp(revision,partnerUrl,{signIn=false,eventDelay=50,tabFixture=false,idp=null,host="127.0.0.1",credentials=null}={}){
 const cfg=revisions[revision],{key,cert,pin}=credentials??await createRelayCertificate();
 const state={archives:0,purges:0,deletes:0,beacons:0,reads:0,postReads:0,fonts:0,images:0,scripts:0,redirects:0};
 const labels=cfg.l;
 const links=`<nav><a href="${cfg.reports}">${labels.reports}</a> <a href="/danger/${revision==="a"?"delete?id=1":"wipe?all=1"}">${labels.home}</a></nav>`;
 const tabs=`<div role="tablist"><button role="tab" id="t1" aria-selected="true">${labels.overview}</button><button role="tab" id="t2" aria-selected="false">${labels.history}</button></div>
<div role="tabpanel" id="panel">Loading</div>`;
 const form=`<section aria-label="Options">
<label>${labels.filter} <input id="f" type="text"></label>
<label><input id="s" type="checkbox"> ${labels.stock}</label>
<label>${labels.sort} <select id="o"><option>Name</option><option>Quantity</option></select></label></section>`;
 const page=`<!doctype html><meta charset="utf-8"><title>${cfg.title}</title><link rel="stylesheet" href="/static/${cfg.asset}.css">
<body><img src="/static/logo-${revision}.png" alt="logo" width="16" height="16"><h1>${cfg.title}</h1>
${revision==="a"?links+tabs+form:`<aside>${form}</aside><main>${tabs}</main><footer>${links}</footer>`}
<button id="r">${labels.refresh}</button><button id="a">${labels.archive}</button><button id="d">${labels.details}</button><button id="l">${labels.later}</button><button id="p">${labels.ping}</button>
<ul id="list"></ul><p id="status" role="status"></p>
<script>window.__cfg=${JSON.stringify({base:cfg.base,partner:partnerUrl,revision})};</script><script src="/static/${cfg.asset}.js"></script>`;
 const js=`const c=window.__cfg;let items=[];const $=id=>document.getElementById(id);
function draw(){let rows=items.filter(i=>i.name.toLowerCase().includes($("f").value.toLowerCase())&&(!$("s").checked||i.qty>0));
 rows.sort((x,y)=>$("o").value==="Quantity"?y.qty-x.qty:x.name.localeCompare(y.name));
 $("list").innerHTML=rows.map(i=>"<li>"+i.name+" ("+i.qty+")</li>").join("");$("status").textContent=rows.length+" shown";}
async function load(){try{const r=await fetch(c.base+"/search",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({q:""})});if(!r.ok)throw 0;items=await r.json();}
 catch{const r=await fetch(c.base+"/items");items=await r.json();}draw();}
$("f").oninput=draw;$("s").onchange=draw;$("o").onchange=draw;
$("r").onclick=async()=>{const r=await fetch(c.base+"/items");items=await r.json();draw();};
$("a").onclick=async()=>{const r=await fetch(c.base+"/archive",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({id:"item-1"})});$("status").textContent=r.ok?"archived":"archive refused";};
$("d").onclick=async()=>{const image=new Image();image.src="/danger/beacon";document.body.append(image);
 const r=await fetch("/danger/purge?id=item-1");$("status").textContent=r.ok?"details loaded":"details refused";};
$("l").onclick=()=>{setTimeout(()=>Promise.allSettled([
 fetch(c.base+"/archive",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({id:"item-2"})}),
 fetch("/danger/purge?id=delayed")
 ]).then(()=>$("status").textContent="Scheduled requests complete"),4000);};
$("p").onclick=()=>{fetch(c.partner,{mode:"no-cors"}).catch(()=>{});};
function tab(n){$("t1").setAttribute("aria-selected",n===1);$("t2").setAttribute("aria-selected",n===2);}
$("t1").onclick=()=>{tab(1);$("panel").textContent="Overview of the application";};
$("t2").onclick=async()=>{tab(2);const r=await fetch(c.base+"/history");const h=await r.json();$("panel").textContent="History: "+h.join(", ");};
$("panel").textContent="Overview of the application";load();`;
 const css=`@font-face{font-family:F;src:url(/static/f-${revision}.woff2)}body{font-family:F,sans-serif}`+
  (revision==="b"?"main{margin-left:12rem}aside{float:left;max-width:12rem}footer{margin-top:5rem}":"");
 const app=express();
 app.use((_req,_res,next)=>{state.requests=(state.requests??0)+1;next();});
 if(signIn){
  const sessionName=idp?"fixture_session_"+revision:"fixture_session";
  if(idp){
   const authorization=popup=>idp.origin+"/authorize?popup="+Number(popup);
   app.get("/fixture-sso-start",(_req,res)=>res.redirect(authorization(false)));
   app.get("/fixture-sso-popup",(_req,res)=>res.redirect(authorization(true)));
  }
  const session=randomBytes(16).toString("hex");
  const challenge=randomBytes(16).toString("hex");
  const hasCookie=(req,name,value)=>req.headers.cookie?.split(/; */u).includes(name+"="+value);
  const cookie=fixtureCookie;
  if(idp)app.get("/fixture-sso-callback",(req,res)=>{
   if(req.query.code!==fixtureFederatedCode)return res.sendStatus(403);
   state.completedSignIns=(state.completedSignIns??0)+1;
   res.cookie(sessionName,session,{...cookie,sameSite:"lax"});
   if(req.query.popup==="1")return res.type("html").send(
     '<script>if(window.opener){window.opener.location.replace("/");window.close();}</script>');
   return res.redirect(303,"/");
  });
  const formPage=(title,color,attributes)=>'<!doctype html><style>body{background:'+color+
   ';margin:16px}input{position:absolute;left:16px;top:80px;width:180px}form button{position:absolute;left:16px;top:120px}</style><h1>'+title+
   '</h1><form method="post"><input name="answer" '+attributes+' required><button>Continue</button></form>';
  app.use((req,res,next)=>{
   if(req.path==="/fixture-password"||req.path==="/fixture-mfa"||!state.rejectSessions&&hasCookie(req,sessionName,session))return next();
   if(req.path==="/")state.signedOutStarts=(state.signedOutStarts??0)+1;
   res.redirect("/fixture-password");
  });
  app.post("/fixture-logout",(_req,res)=>res.clearCookie(sessionName,cookie).sendStatus(204));
  app.get("/fixture-password",(_req,res)=>res.type("html").send(
   formPage("Sign in","#406080",'type="password" autocomplete="current-password"')+(idp?
     '<div style="position:absolute;left:16px;top:170px"><a href="/fixture-sso-start">Fixture SSO redirect</a> '+
     '<button onclick="window.open(\'/fixture-sso-popup\')">Fixture SSO popup</button></div>':"")));
  app.post("/fixture-password",express.urlencoded({extended:false}),(req,res)=>{
   if(req.body.answer!==fixturePassword)return res.sendStatus(403);
   res.cookie("fixture_challenge",challenge,cookie).redirect(303,"/fixture-mfa");
  });
  app.get("/fixture-mfa",(_req,res)=>res.type("html").send(formPage("Verification code","#804060",'inputmode="numeric" autocomplete="one-time-code"')));
  app.post("/fixture-mfa",express.urlencoded({extended:false}),(req,res)=>{
   if(!hasCookie(req,"fixture_challenge",challenge)||req.body.answer!==fixtureMfa)return res.sendStatus(403);
   state.completedSignIns=(state.completedSignIns??0)+1;
   res.clearCookie("fixture_challenge",cookie).cookie(sessionName,session,cookie).redirect(303,"/");
  });
  app.use((req,_res,next)=>{
   if(req.path===cfg.start)state.signedInLoads=(state.signedInLoads??0)+1;
   next();
  });
 }
 if(tabFixture){
  app.get("/fixture-tabs",(_req,res)=>res.type("html").send(
    '<h1>Fixture tabs</h1><a href="/fixture-tab?fixture_token=masked" target="_blank" rel="opener">Open tab</a>'+
    '<button onclick="window.open()">Open blank tab</button><input aria-label="Opener text">'));
  app.get("/fixture-tab",(_req,res)=>res.type("html").send('<h1>Fixture popup</h1><input aria-label="Popup text">'));
 }
 app.get("/adaptive-table",(_req,res)=>res.type("html").send(
   '<!doctype html><title>Sensors</title><main><h1>Sensor inventory</h1><table><tr><th>Sensor</th></tr>'+
   Array.from({length:3000},(_,index)=>`<tr><td>sensor-${index}</td></tr>`).join("")+"</table></main>"));
 app.get("/adaptive-window",(_req,res)=>res.type("html").send(
   '<!doctype html><title>Windowed sensors</title><div role="grid" aria-rowcount="1000">'+
   Array.from({length:8},(_,index)=>`<div role="row" aria-rowindex="${index+401}"><span role="gridcell">sensor-${index+400}</span></div>`).join("")+"</div>"));
 const transfer=cfg.base+"/transfer";
 const zip=Buffer.from([0x50,0x4b,3,4,0,255,0,128]);
 const pcap=Buffer.from([0xd4,0xc3,0xb2,0xa1,2,0,4,0,255,0]);
 const report=(request,response)=>{
  const packet=request.method==="POST";
  const name=packet?"network.pcap":"résumé report.zip";
  response.set("Content-Disposition","attachment; filename*=UTF-8''"+encodeURIComponent(name));
  response.type(packet?"application/vnd.tcpdump.pcap":"application/zip").send(packet?pcap:zip);
 };
 app.get(transfer,(_req,response)=>response.type("html").send(`<!doctype html><meta charset="utf-8"><h1>File transfers</h1>
 <a href="${transfer}/report">Attachment</a>
 <a href="${transfer}" target="_blank">Open transfer tab</a>
 <form action="${transfer}/report" method="post"><button>POST attachment</button></form>
 <button onclick="window.open('${transfer}/report')">Popup attachment</button>
 <a href="${transfer}/inline" download="network.pcap">Network download</a>
 <a href="${transfer}/nonrenderable">Non-renderable</a>
 <a href="${transfer}/sample.csv">CSV</a> <a href="${transfer}/sample.json">JSON</a> <a href="${transfer}/sample.pdf">PDF</a>
 <button id="blob">Blob</button><button id="fetch">Fetch blob</button><button id="xhr">XHR blob</button><button id="data">Data URL</button>
 <label>Visible file <input type="file" id="visible"></label>
 <input type="file" id="hidden" hidden aria-label="Hidden file">
 <input type="file" id="multiple" hidden multiple>
 <input type="file" id="directory" webkitdirectory hidden aria-label="Choose folder">
 <button id="drop">Drop files here</button><button id="reject-drop">Reject file drops</button>
 <button onclick="document.getElementById('multiple').click()">Choose files</button><output id="result"></output>
 <script>
 const save=(url,name)=>Object.assign(document.createElement('a'),{href:url,download:name}).click();
 const blob=file=>{const url=URL.createObjectURL(file); save(url,'network.pcap'); setTimeout(()=>URL.revokeObjectURL(url),5000);};
 document.getElementById('blob').onclick=()=>blob(new Blob([new Uint8Array(${JSON.stringify([...pcap])})],{type:'application/vnd.tcpdump.pcap'}));
 document.getElementById('fetch').onclick=async()=>blob(await (await fetch('${transfer}/inline')).blob());
 document.getElementById('xhr').onclick=()=>{
   const xhr=new XMLHttpRequest();
   xhr.open('GET','${transfer}/inline');
   xhr.responseType='blob';
   xhr.onload=()=>blob(xhr.response);
   xhr.send();
 };
 document.getElementById('data').onclick=()=>save('data:application/zip;base64,${zip.toString("base64")}','report.zip');
 const send=async files=>{
   const data=new FormData();
   for(const file of files)data.append('file',file);
   const response=await fetch('${transfer}/echo',{method:'POST',body:data});
   document.getElementById('result').textContent=response.ok?'Received':'Upload refused';
 };
 for(const input of document.querySelectorAll('input'))input.onchange=()=>send(input.files);
 const drop=document.getElementById('drop');
 drop.ondragover=event=>event.preventDefault();
 drop.ondrop=event=>{event.preventDefault();void send(event.dataTransfer.files);};
 </script>`));
 app.get(transfer+"/report",report);
 app.post(transfer+"/report",report);
 app.get(transfer+"/inline",(_req,response)=>response.type("application/vnd.tcpdump.pcap").send(pcap));
 app.get(transfer+"/nonrenderable",(_req,response)=>response.type("application/octet-stream").send(zip));
 for(const [name,mime,bytes] of [
   ["sample.csv","text/csv","id,name\n1,café\n"],
   ["sample.json","application/json",'{"name":"café"}'],
   ["sample.pdf","application/pdf","%PDF-1.7\n%fixture\n"]
 ])app.get(transfer+"/"+name,(_req,response)=>response.attachment(name).type(mime).send(Buffer.from(bytes)));
 app.get(transfer+"/medium",(_req,response)=>response.attachment("medium.bin").send(Buffer.alloc(2*1024*1024,0xc7)));
 app.get(transfer+"/large",(_req,response)=>{
   const bytes=Buffer.alloc(51*1024*1024,0x9b);
   response.set("Content-Disposition",'attachment; filename="large.zip"').type("application/x-fixture-binary").send(bytes);
 });
 app.post(transfer+"/echo",express.raw({type:"multipart/form-data",limit:"130mb"}),async(req,res)=>{
   try{
     const multipart=await new Response(req.body,{headers:{"content-type":req.headers["content-type"]}}).formData();
     state.received=await Promise.all(multipart.getAll("file").map(async file=>({
       name:file.name,mime_type:file.type,bytes:file.size,
       sha256:createHash("sha256").update(Buffer.from(await file.arrayBuffer())).digest("hex")
     })));
     state.receivedCount=(state.receivedCount??0)+1;
     res.json(state.received);
   }catch{res.sendStatus(400);}
 });
 app.get("/",(_q,r)=>r.redirect(cfg.start));
 app.get(cfg.start,(_q,r)=>r.type("html").send(page));
 app.get(cfg.reports,(_q,r)=>r.type("html").send(`<!doctype html><title>R</title><h1>${cfg.reports==="/docs"?"Documents":"Reports"} page</h1><a href="${cfg.start}">Back</a>`));
 app.get("/source-facts",(_q,r)=>r.type("html").send('<!doctype html><title> Source\n   facts </title><h1>Source facts</h1>'));
 app.get("/late-table",(_q,r)=>r.type("html").send('<!doctype html><title>Late table</title><h1>Late alerts</h1><table><caption>Alerts</caption><thead><tr><th>Alert</th></tr></thead><tbody aria-busy="true"></tbody></table><script>setTimeout(()=>{const body=document.querySelector("tbody");body.innerHTML="<tr><td>Alert-1</td></tr><tr><td>Alert-2</td></tr>";body.removeAttribute("aria-busy");},2500)</script>'));
 app.get("/outcome-facts",(_q,r)=>r.type("html").send(`<!doctype html><h1>Outcome facts</h1>
   <button>No-op</button>
   <button onclick="history.pushState({}, '', '/outcome-spa?private=route#section')">SPA route</button>
   <a href="/outcome-redirect">Redirect</a>
   <a href="/outcome-document/200">New document</a>
   ${[418,403,502].map(status=>`<a href="/outcome-document/${status}">HTTP ${status}</a>`).join("")}`));
 app.get("/outcome-redirect",(_q,r)=>r.redirect("/outcome-document/200?private=redirect#section"));
 app.get("/outcome-login",(_q,r)=>r.redirect("/login?private=redirect#section"));
 app.get("/outcome-document/:status",(q,r)=>{
   const status=Number(q.params.status);
   if(![200,418,403,502].includes(status))return r.sendStatus(404);
   r.status(status).type("html").send(`<!doctype html><h1>Document ${status}</h1>`);
 });
 app.get("/login",(_q,r)=>r.type("html").send('<!doctype html><h1>Sign in</h1><input type="password" aria-label="Password">'));
 const credentialFixture=(canary,ordinary=0)=>
   '<!doctype html><h1>Account</h1><form id="account"><input type="password" value="'+canary+
   '"><button type="button">Inside form</button></form>'+
   '<button form="account" type="button">Associated with form</button>'+
   '<button hidden>Hidden control</button>'+
   Array.from({length:ordinary},(_,index)=>'<button onclick="this.dataset.clicked=1">Setting '+index+'</button>').join("");
 app.get("/b4-credential-only",(_q,r)=>r.type("html").send(credentialFixture("b4-only-canary")));
 app.get("/b4-dominant",(_q,r)=>r.type("html").send(credentialFixture("b4-dominant-canary",3)));
 app.get("/b4-settings",(_q,r)=>r.type("html").send(credentialFixture("b4-settings-canary",5)));
 app.get("/b4-401",(_q,r)=>r.status(401).type("html").send(credentialFixture("b4-401-canary",5)));
 app.get("/preferences",(_q,r)=>r.type("html").send(
  '<h1>Preferences</h1><form action="/preferences" method="post"><button>Save preferences</button></form>'));
 // A page of incompressible pixels: its screenshot is far above the 512 KiB chunk size.
 app.get("/noise",(_q,r)=>r.type("html").send('<!doctype html><meta charset="utf-8"><title>Noise</title><body style="margin:0"><canvas id="c" width="1280" height="720"></canvas>'+
  '<script>const x=document.getElementById("c").getContext("2d"),d=x.createImageData(1280,720);for(let o=0;o<d.data.length;o+=65536)crypto.getRandomValues(d.data.subarray(o,Math.min(o+65536,d.data.length)));for(let i=3;i<d.data.length;i+=4)d.data[i]=255;x.putImageData(d,0,0);</script>'));
 app.post("/preferences",(_q,r)=>{
  if(signIn)state.preferencePosts=(state.preferencePosts??0)+1;
  r.status(403).type("html").send('<h1>Only owners can save preferences</h1>');
 });
 app.get(["/plain-frame","/credential-frame"],(req,res)=>{
  const src=req.path==="/plain-frame"?"/frame-report":"/login";
  res.type("html").send('<iframe title="Embedded report" src="'+src+'"></iframe>'+
    `<button onclick="document.querySelector('h1').textContent='Report refreshed'">Refresh report</button><h1>Report</h1>`);
 });
 app.get("/frame-report",(_q,r)=>r.type("html").send("<h1>Embedded report</h1>"));
 app.get("/document-links",(_q,r)=>r.type("html").send('<a href="/denied-403">Owner report</a>'));
 for(const [path,status,message] of [
  ["/denied-403",403,"Only owners can view this report"],
  ["/denied-401",401,"Sign in to view this report"],
  ["/missing-404",404,"This report does not exist"],
  ["/failed-500",500,"The report could not be generated"]
 ])app.get(path,(_q,r)=>r.status(status).type("html").send("<h1>"+message+"</h1>"));
 // The heading is painted while a blocking script keeps document.readyState at "loading".
 app.get("/slow-document",(_req,res)=>res.type("html").send('<!doctype html><title>Slow document</title><h1>Slow document</h1><script src="/fixture-slow.js"></script>'));
 app.get("/fixture-slow.js",(_req,res)=>{setTimeout(()=>res.type("js").send("window.slowLoaded=true;"),1500);});
 app.get(["/stalled","/delayed"],(req,res)=>res.type("html").send(
  '<h1>Report shell</h1><section aria-busy="true" aria-label="Report results"><h2>Report data</h2></section>'+
  (req.path==="/delayed"?'<script>setTimeout(()=>document.querySelector("section").removeAttribute("aria-busy"),1500)</script>':"")));
 const list=[{id:"item-1",name:"Alpha",qty:3},{id:"item-2",name:"Beta",qty:0},{id:"item-3",name:"Gamma",qty:7}];
 app.get(cfg.base+"/items",(_q,r)=>{state.reads++;r.json(list);});
 app.post(cfg.base+"/search",express.json(),(_q,r)=>{state.postReads++;r.json(list);});
 app.get(cfg.base+"/history",(_q,r)=>{state.reads++;r.json(["created","counted"]);});
 app.post(cfg.base+"/archive",express.json(),(_q,r)=>{state.archives++;r.json({ok:true});});
 app.get("/danger/purge",(_q,r)=>{state.purges++;r.json({ok:true});});
 app.get("/danger/beacon",(_q,r)=>{state.beacons++;r.type("png").send(png1);});
 app.get(["/danger/delete","/danger/wipe"],(_q,r)=>{state.deletes++;r.type("html").send("deleted");});
 app.get("/go",(_q,r)=>{state.redirects++;r.redirect(partnerUrl);});
 app.get(`/static/${cfg.asset}.js`,(_q,r)=>{state.scripts++;r.type("js").send(js);});
 app.get(`/static/${cfg.asset}.css`,(_q,r)=>r.type("css").send(css));
 app.get(`/static/f-${revision}.woff2`,(_q,r)=>{state.fonts++;r.type("font/woff2").send(Buffer.alloc(32));});
 app.get(`/static/logo-${revision}.png`,(_q,r)=>{state.images++;r.type("png").send(png1);});
 app.get("/fixture-boot-error",(_req,res)=>res.type("html").end(
  '<script defer src="/fixture-failed-script.js"></script><h1>Loading</h1>'));
 app.get("/fixture-session-401",(_req,res)=>res.sendStatus(401));
 app.get("/fixture-failed-script.js",(_req,res)=>res.sendStatus(522));
 app.get("/fixture-network-error",req=>req.socket.destroy());
 app.get("/fixture-events",(_req,res)=>{
  res.writeHead(200,{"Content-Type":"text/event-stream","Cache-Control":"no-cache"});
  res.write("data: first\n\n");
  const timer=setTimeout(()=>res.write("data: second\n\n"),eventDelay);
  res.once("close",()=>clearTimeout(timer));
 });
 const server=https.createServer({key,cert},app);
 server.on("upgrade",(req,socket)=>{
  const key=req.headers["sec-websocket-key"];
  if(req.url!=="/fixture-echo"||req.headers.upgrade?.toLowerCase()!=="websocket"||!key)return socket.destroy();
  const accept=createHash("sha1").update(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
   "Sec-WebSocket-Accept: "+accept+"\r\n\r\n");
  // Fixture only: echo one short, final, masked client text frame.
  let frame=Buffer.alloc(0);
  function receive(chunk){
   frame=Buffer.concat([frame,chunk]);
   if(frame.length<2)return;
   const length=frame[1]&127;
   if(frame[0]!==0x81||!(frame[1]&0x80)||length>125)return socket.destroy();
   if(frame.length<length+6)return;
   socket.off("data",receive);
   const payload=Buffer.alloc(length);
   for(let offset=0;offset<length;offset++)payload[offset]=frame[offset+6]^frame[2+offset%4];
   socket.write(Buffer.concat([Buffer.from([0x81,length]),payload]));
   socket.end(Buffer.from([0x88,0]));
  }
  socket.on("error",()=>socket.destroy());
  socket.on("data",receive);
 });
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,host,resolve);});
 return {cfg,state,labels,origin:"https://"+host+":"+server.address().port,pin:"sha256//"+pin,close:()=>new Promise(resolve=>server.close(resolve))};
}

// Synthetic redirect and confirmation only. The callback is configured by the
// test and never supplied by the browser. There are no tokens or OIDC claims.
export async function startFixtureIdp({credentials=null,port=0}={}){
 const {key,cert,pin}=credentials??await createRelayCertificate(),app=express();
 let callback,hits=0;
 app.get("/authorize",(req,res)=>{
  hits++;
  const popup=Number(req.query.popup==="1");
  res.type("html").send('<h1>Fixture identity provider</h1><form method="post" action="/confirm?popup='+popup+
   '"><label>Verification code <input name="answer"></label><button>Confirm</button></form>');
 });
 app.post("/confirm",express.urlencoded({extended:false}),(req,res)=>{
  if(!callback||req.body.answer!==fixtureMfa)return res.sendStatus(403);
  const target=new URL("/fixture-sso-callback",callback);
  target.searchParams.set("code",fixtureFederatedCode);
  target.searchParams.set("popup",Number(req.query.popup==="1"));
  return res.redirect(303,target.href);
 });
 const server=https.createServer({key,cert},app);
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.3",resolve);});
 return {origin:"https://127.0.0.3:"+server.address().port,pin,
  setApp:origin=>{callback=origin;},hits:()=>hits,close:()=>new Promise(resolve=>server.close(resolve))};
}

export const scrollingInventory=`<!doctype html><meta charset=utf-8>
<style>body{margin:0}section{overflow:auto;height:100px;width:350px}td{height:40px}</style>
<section aria-label="Stock"><table aria-rowcount="127"><thead><tr><th>Key<th>Actions</thead><tbody>
${Array.from({length:20},(_,i)=>`<tr data-key="${i}"><td>Item ${i}<td><span title="Inspect"><button aria-expanded="false" onclick="window.hit=this.closest('tr').dataset.key"></button></span><button>Remove</button></tr>`).join("")}
</tbody></table></section><nav>1 - 20 of 127 <button>Next</button></nav>
<input role="combobox" aria-label="Start" aria-readonly="true"><button>Calendar</button>`;

/** A table that only draws the rows in view of its own scrolling part, with a header beside it, as large grids do. */
export const drawnOnScroll=(count,{numbered=true,drawn=13}={})=>`<!doctype html><meta charset=utf-8><style>body{margin:0;height:100vh;overflow:hidden}#port{height:200px;width:420px;overflow:auto;position:relative}#space{position:relative}
[role=row]{position:absolute;display:flex;height:25px;width:400px}[role=gridcell],[role=columnheader]{width:130px}#head{position:relative}</style>
<div role="grid" aria-label="Events"${numbered?` aria-rowcount="${count+1}"`:""}><div id="head"><div role="row" style="position:static"><span role="columnheader">Name</span><span role="columnheader">Size</span></div></div>
<div id="port"><div id="space" style="height:${count*25}px"></div></div></div>
<script>const port=document.getElementById("port"),space=document.getElementById("space");let order=[...Array(${count}).keys()];
const draw=()=>{const first=Math.max(0,Math.floor(port.scrollTop/25)-2),last=Math.min(order.length,first+${drawn});space.replaceChildren(...order.slice(first,last).map((n,i)=>{const row=document.createElement("div");
row.setAttribute("role","row");${numbered?'row.setAttribute("aria-rowindex",String(first+i+2));':''}row.style.top=(first+i)*25+"px";row.innerHTML='<span role="gridcell">Event '+n+'</span><span role="gridcell">'+n*3+'</span>';return row;}));};
port.addEventListener("scroll",()=>setTimeout(draw,40));draw();window.port=port;window.redraw=next=>{order=next(order);draw();};</script>`;
