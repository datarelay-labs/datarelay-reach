import {createServer} from "node:net";

// Reserve `count` distinct loopback ports. All of them are held open at the same time so the operating system cannot hand
// the same port out twice, then released together. Another process may still take one before it is used; callers that bind
// late accept that remaining, much smaller window.
export async function freePorts(count){
 if(!Number.isSafeInteger(count)||count<1||count>64)throw Error("Invalid port count");
 const servers=[];
 try{
  for(let i=0;i<count;i++){
   const server=createServer();
   await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
   servers.push(server);
  }
  return servers.map(server=>server.address().port);
 }finally{
  await Promise.all(servers.map(server=>new Promise(resolve=>server.close(()=>resolve()))));
 }
}
