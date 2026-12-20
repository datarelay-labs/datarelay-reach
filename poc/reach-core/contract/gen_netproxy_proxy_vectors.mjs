// Read-only vector generator for the Rust `reach-netproxy::proxy` admission of a public CONNECT.
// It drives the real Node in-process proxy (browser/native_tunnel_proxy.mjs) over loopback sockets with a scripted
// resolver (a name beginning "denied" is refused, every other name is 127.0.0.1) and one loopback echo server. No
// outside network name is resolved and nothing is dialled but that echo server.
import net from "node:net";
import {once} from "node:events";
import {readFile,writeFile} from "node:fs/promises";
import {pathToFileURL} from "node:url";
import {openNativeTunnelProxy} from "../../browser/native_tunnel_proxy.mjs";

// `{port}` is the echo server's port, filled in by whoever replays the vectors.
export const authorities=[
  "ok.test:{port}","OK.TEST:{port}","ok.test.:{port}","sub.ok.test:{port}","xn--bcher-kva.example:{port}","bücher.example:{port}",
  "127.0.0.1:{port}","[::1]:{port}","[::ffff:127.0.0.1]:{port}","0.0.0.0:{port}","1.2.3:{port}","256.1.1.1:{port}","localhost:{port}",
  "denied.test:{port}","denied-too.test:{port}",
  "ok.test","ok.test:","ok.test:0","ok.test:00","ok.test:65536","ok.test:99999","ok.test:abc","ok.test:+{port}","ok.test:{port}0",
  "ok.test:{port}:{port}",":{port}","user@ok.test:{port}","user:pw@ok.test:{port}","ok.test:{port}/path","ok.test:{port}?q=1",
  "ok_test.test:{port}","-ok.test:{port}","ok-.test:{port}","ok..test:{port}",".ok.test:{port}","ok%2Etest:{port}","ok.test%20:{port}",
  "http://ok.test:{port}","//ok.test:{port}","*.test:{port}",
  "a".repeat(63)+".test:{port}","a".repeat(300)+".test:{port}",
  "ok.test:1"
];

async function reachable(proxy,authority){
  const authorization="Basic "+Buffer.from(proxy.proxy.username+":"+proxy.proxy.password).toString("base64");
  const socket=net.connect(Number(new URL(proxy.proxy.server).port),"127.0.0.1");
  socket.setTimeout(3000,()=>socket.destroy());
  socket.on("error",()=>{});
  await once(socket,"connect");
  socket.write("CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\nProxy-Authorization: "+authorization+"\r\n\r\n");
  // One reader: the answer head, then (for a 200) whatever the tunnel echoes back.
  return await new Promise(resolve=>{
    let text="",status=null,pinged=false;
    const finish=value=>{socket.destroy();resolve(value);};
    socket.on("close",()=>finish(status===null?"none":status==="200"?"200-no-echo":status));
    socket.on("data",chunk=>{
      text+=chunk.toString("latin1");
      if(status===null){
        const end=text.indexOf("\r\n\r\n");
        if(end<0)return;
        status=/^HTTP\/1\.[01] (\d{3})/u.exec(text)?.[1]??"none";
        text=text.slice(end+4);
        if(status!=="200")return finish(status);
        socket.write("ping");
        pinged=true;
      }
      if(pinged&&text.includes("ping"))finish("200");
    });
  });
}

export async function proxyVectors(){
  const open=new Set();
  const echo=net.createServer(socket=>{open.add(socket);socket.on("close",()=>open.delete(socket));socket.on("error",()=>{});socket.pipe(socket);});
  echo.listen(0,"127.0.0.1");
  await once(echo,"listening");
  const port=echo.address().port;
  const proxy=await openNativeTunnelProxy({publicContext:true,resolveDestination:async host=>{
    if(host.startsWith("denied"))throw Error("refused");
    return ["127.0.0.1"];
  }});
  try{
    const cases=[];
    for(const authority of authorities)
    {const started=Date.now();cases.push({authority,status:await reachable(proxy,authority.replaceAll("{port}",String(port)))});if(process.env.VECTOR_TRACE)console.error(authority.slice(0,40),cases.at(-1).status,Date.now()-started);}
    return {context:"public",resolver:"a name starting with \"denied\" is refused; every other name is 127.0.0.1",cases};
  }finally{
    await proxy.close();
    await new Promise(resolve=>{for(const socket of open)socket.destroy();echo.close(resolve);});
  }
}

if(import.meta.url===pathToFileURL(process.argv[1]).href){
  const target=new URL("./netproxy-proxy.vectors.json",import.meta.url);
  const generated=await proxyVectors();
  if(process.argv.includes("--write"))await writeFile(target,JSON.stringify(generated,null,2)+"\n");
  else console.log(JSON.stringify(generated,null,2));
  void readFile;
}
