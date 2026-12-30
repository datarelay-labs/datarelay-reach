// A synthetic registered site for the supervisor tests: HTTPS on a pinned ephemeral key, a session cookie and a localStorage
// item set by the page, and a page that shows whether the cookie came back. Prints one JSON line {port,pin} when listening.
import https from "node:https";
import {createRelayCertificate} from "../../../../../browser/pinned_browser_proxy.mjs";

const {key,cert,pin}=await createRelayCertificate();
// A test that read only the first line has closed its end of this pipe; later hit lines must not take the fixture down.
process.stdout.on("error",()=>{});
const ticketApp=`<!doctype html><title>Tickets</title><style>body{font:14px sans-serif;margin:24px}label{display:block;margin:6px}dialog{border:1px solid}</style>
<nav><button id=new>New ticket</button> <button id=all>All tickets</button> <button id=report>Report</button></nav><main id=view></main>
<script>
const view=document.getElementById("view"),ask=path=>fetch("/tickets/"+path,{method:path.startsWith("save")||path.startsWith("close")?"POST":"GET"}).then(r=>r.json());
const names=["Mail does not arrive","Sensor is offline","Report is empty","Sign-in fails","Disk is full"];
const field=(id,name)=>"<label>"+name+" <input id="+id+"></label>";
let saved=0;
async function form(){await ask("form");view.innerHTML="<h1>New ticket</h1>"+field("title","Title")+field("customer","Customer")+field("contact","Contact")+
 "<label>Priority <select id=priority><option>Low<option>Normal<option>High</select></label><label>Description <textarea id=text></textarea></label><button id=save>Save ticket</button><p><a href=#ticket id=said></a></p>";
 document.getElementById("save").onclick=async()=>{const v=id=>document.getElementById(id).value;await ask("save");saved++;
  document.getElementById("said").textContent="Saved ticket for "+v("customer")+" "+v("contact")+" "+v("priority")+": "+v("title")+" / "+v("text").length;};}
async function list(){await ask("list");view.innerHTML="<h1>All tickets</h1>"+field("find","Search")+"<button id=go>Find</button><div id=rows></div>";
 const rows=(from,q)=>{document.getElementById("rows").innerHTML="<table><tr><th>Ticket<th>Subject<th>State<th>Action"+Array.from({length:q?6:40},(_,i)=>from+i).map(n=>
  "<tr><td>T-"+n+"<td>"+(q||names[n%5])+"<td>"+(n%3?"Open":"Waiting")+"<td><button data-n="+n+">Open T-"+n+"</button>").join("")+"</table>";
  for(const b of document.querySelectorAll("[data-n]"))b.onclick=()=>detail(b.dataset.n);};
 rows(100);document.getElementById("go").onclick=async()=>{await ask("find");rows(500,document.getElementById("find").value);};}
async function detail(n){await ask("one");view.innerHTML="<h1>Ticket T-"+n+"</h1><p>State <a href=#state id=state>Open</a></p><ul>"+Array.from({length:20},(_,i)=>"<li>Note "+i+" of the ticket").join("")+"</ul><button id=close>Close ticket</button><dialog id=d><p>Close this ticket?</p><button id=yes>Yes, close it</button></dialog>";
 document.getElementById("close").onclick=()=>document.getElementById("d").showModal();
 document.getElementById("yes").onclick=async()=>{await ask("close");document.getElementById("d").close();document.getElementById("state").textContent="Closed T-"+n;};}
async function report(){await ask("report");view.innerHTML="<h1>Report</h1>"+Array.from({length:12},(_,i)=>"<h2><a href=#team>Team "+i+"</a></h2><p>"+(i*7+3)+" open tickets, "+(i*3+1)+" waiting</p>").join("");}
document.getElementById("new").onclick=form;document.getElementById("all").onclick=list;document.getElementById("report").onclick=report;form();
</script>`;
const server=https.createServer({key,cert},(request,response)=>{
  // One line per document served, so a test can tell that the browser really reached this site.
  if(request.url==="/")process.stdout.write(JSON.stringify({hit:request.url})+"\n");
  const member=/(?:^|; )session=abc123(?:;|$)/.test(request.headers.cookie??"");
  response.setHeader("Content-Type","text/html");
  if(request.url==="/upload"){
    // A page that tells what the browser handed it: the name, the size and the SHA-256 of the file chosen.
    response.end("<!doctype html><title>Upload fixture</title><h1>Upload</h1><label>Visible file <input type=file></label>"+
      "<h2 id=echo>nothing yet</h2>"+
      "<script>document.querySelector('input').addEventListener('change',async event=>{"+
      "const file=event.target.files[0];const digest=await crypto.subtle.digest('SHA-256',await file.arrayBuffer());"+
      "const hex=[...new Uint8Array(digest)].map(byte=>byte.toString(16).padStart(2,'0')).join('');"+
      "document.getElementById('echo').textContent='echo:'+file.name+':'+file.size+':'+hex;});</script>");
    return;
  }
  // A tenant the page picks for the browser, in a cookie and in localStorage, and a page that says which one it holds:
  // what a site that keeps the person's tenant in the browser looks like to two browsers of one member.
  const picked=/^\/tenant\/([a-z0-9-]{1,20})$/.exec(request.url);
  if(picked){
    response.setHeader("Set-Cookie",["session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
      "tenant="+picked[1]+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"]);
    response.end("<!doctype html><title>Tenant</title><h1>Tenant picked "+picked[1]+"</h1>"+
      "<script>localStorage.setItem('tenant','"+picked[1]+"')</script>");
    return;
  }
  if(request.url==="/tabs"){
    response.end('<!doctype html><title>Tabs</title><a href="/child" target="_blank">Open child</a>');
    return;
  }
  if(request.url==="/child"){
    response.end('<!doctype html><title>Child</title><button onclick="window.close()">Close child</button>');
    return;
  }
  // A page that takes its time, and one to write on that shows what it holds.
  if(request.url==="/slow"){
    setTimeout(()=>response.end("<!doctype html><title>Slow</title><h1>Arrived late</h1>"),4000);
    return;
  }
  if(request.url==="/notes"){
    response.end("<!doctype html><title>Notes</title><h1>Notes</h1><textarea id=note aria-label=Note style='width:600px;height:200px'></textarea>"+
      "<h2 id=echo>Holds nothing</h2><h3 id=size></h3><button onclick=\"document.getElementById('echo').textContent='Pressed'\">Press</button>"+
      "<script>document.getElementById('note').addEventListener('input',event=>{document.getElementById('echo').textContent='Holds '+event.target.value;});"+
      "const size=()=>{document.getElementById('size').textContent='Window '+innerWidth+'x'+innerHeight;};addEventListener('resize',size);size();</script>");
    return;
  }
  // An overview that never stands still: a map whose arcs run, a spinner and a counter, as security consoles have them.
  if(request.url==="/moving"){
    response.end("<!doctype html><title>Moving</title><style>@keyframes s{to{transform:rotate(360deg)}}i{display:block;width:40px;height:40px;border:4px solid #08c;border-top-color:transparent;border-radius:50%;animation:s 1s linear infinite}</style>"+
      "<h1>Overview</h1><i></i><h2 id=ticks>0</h2><svg width=1000 height=300>"+Array.from({length:14},(_,i)=>"<path d='M"+i*70+" 10 Q 500 290 "+(990-i*70)+" 20' stroke=#c33 fill=none stroke-dasharray='8 8'>"+
      "<animate attributeName=stroke-dashoffset from=0 to=64 dur=1.2s repeatCount=indefinite /></path>").join("")+"</svg>"+
      "<table>"+Array.from({length:40},(_,i)=>"<tr><td>Case "+i+"<td><button onclick=\"document.title='opened "+i+"'\">Open "+i+"</button>").join("")+"</table>"+
      "<script>let n=0;setInterval(()=>{document.getElementById('ticks').textContent=String(++n);},1000)</script>");
    return;
  }
  // A small ticket application, one page whose views come from the server a moment later, as most products are made.
  if(request.url==="/tickets"){response.end(ticketApp);return;}
  if(request.url.startsWith("/tickets/")){
    response.setHeader("Content-Type","application/json");
    setTimeout(()=>response.end(JSON.stringify({url:request.url,at:Date.now()})),request.url.startsWith("/tickets/find")?250:120);
    return;
  }
  if(request.url==="/who"){
    const held=/(?:^|; )tenant=([a-z0-9-]+)/.exec(request.headers.cookie??"");
    response.end("<!doctype html><title>Who</title><h1>Cookie tenant "+(held?held[1]:"none")+"</h1>"+
      "<h2 id=stored>Storage tenant pending</h2><button id=mark onclick=\"document.title='marked'\">Mark this page</button> <a href=\"/tenant/alpha\">Pick alpha</a>"+
      "<script>document.getElementById('stored').textContent='Storage tenant '+(localStorage.getItem('tenant')||'none')</script>");
    return;
  }
  response.setHeader("Set-Cookie","session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600");
  response.end("<!doctype html><title>Registered fixture</title><h1>Dashboard "+(member?"member":"anonymous")+"</h1>"+
    "<img alt=\"\" src=\"https://cdn-fixture.test:"+server.address().port+"/pixel.png\" width=1 height=1>"+
    "<script>localStorage.setItem('pref','dark')</script>");
});
server.listen(0,"127.0.0.1",()=>{
  process.stdout.write(JSON.stringify({port:server.address().port,pin:"sha256//"+pin})+"\n");
});
process.stdin.on("end",()=>process.exit(0));
process.stdin.resume();
