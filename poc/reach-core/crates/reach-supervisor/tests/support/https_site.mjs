// A synthetic registered site for the supervisor tests: HTTPS on a pinned ephemeral key, a session cookie and a localStorage
// item set by the page, and a page that shows whether the cookie came back. Prints one JSON line {port,pin} when listening.
import https from "node:https";
import {createRelayCertificate} from "../../../../../browser/pinned_browser_proxy.mjs";

const {key,cert,pin}=await createRelayCertificate();
// A test that read only the first line has closed its end of this pipe; later hit lines must not take the fixture down.
process.stdout.on("error",()=>{});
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
