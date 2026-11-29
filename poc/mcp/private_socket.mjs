// Single trusted same-UID Unix-domain socket, no TCP listener or reconnect.
// The OS private workspace is the personal operator's transport boundary.
import net from "node:net";
import {join,dirname} from "node:path";
import {lstat,realpath,statfs,chmod} from "node:fs/promises";
const ROOT="/dev/shm";
const workspacePattern=/^\/dev\/shm\/(?:isoc-novnc\.[A-Za-z0-9]{8}\/)?isoc-personal-[A-Za-z0-9]{6}$/;
const parentPattern=/^\/dev\/shm\/isoc-novnc\.[A-Za-z0-9]{8}$/;
async function privateDir(path){
 const st=await lstat(path);
 if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==process.getuid()||
    (st.mode&0o077)!==0||await realpath(path)!==path||(await statfs(path)).type!==0x01021994)
   throw Error("Private owned tmpfs directory required");
}
export async function verifyWrapperWorkspace(path){
 if(typeof path!=="string"||!parentPattern.test(path))throw Error("Invalid wrapper workspace");
 await privateDir(path);return path;
}
export async function verifyWorkspace(path){
 if(process.platform!=="linux"||typeof path!=="string"||!workspacePattern.test(path))throw Error("Invalid socket workspace");
 if(dirname(path)!==ROOT)await verifyWrapperWorkspace(dirname(path));
 await privateDir(path);return path;
}
export async function verifySocket(path){
 if(typeof path!=="string"||path!==join(dirname(path),"mcp.sock"))throw Error("Invalid socket path");
 await verifyWorkspace(dirname(path));
 const st=await lstat(path);
 if(!st.isSocket()||st.uid!==process.getuid()||(st.mode&0o077)!==0||await realpath(path)!==path)
   throw Error("Private owned socket required");
 return path;
}
export async function openPrivateSocket(workspace,onConnection,onDisconnect){
 await verifyWorkspace(workspace);
 if(typeof onConnection!=="function"||typeof onDisconnect!=="function")throw Error("Trusted callbacks required");
 const path=join(workspace,"mcp.sock");
 // Never unlink or reuse an existing path.
 try{await lstat(path);throw Error("Socket path already occupied");}
 catch(e){if(e.code!=="ENOENT")throw e;}
 let peer=null,claimed=false,closing=false,closePromise;
 const listener=net.createServer({allowHalfOpen:false},socket=>{
   if(closing||claimed){socket.destroy();return;}
   claimed=true;peer=socket;
   socket.on("error",()=>socket.destroy());
   socket.once("close",()=>{
     if(!closing)void Promise.resolve().then(onDisconnect).catch(()=>{});
   });
   Promise.resolve().then(()=>onConnection(socket)).catch(()=>socket.destroy());
 });
 function close(){
   if(!closePromise){
     closing=true;peer?.destroy();
     closePromise=new Promise(resolve=>listener.close(()=>resolve()));
   }
   return closePromise;
 }
 try{
   await new Promise((resolve,reject)=>{
     listener.once("error",reject);listener.listen({path,backlog:1},resolve);
   });
   await chmod(path,0o600);
   await verifySocket(path);
   return Object.freeze({path,close});
 }catch(e){await close();throw e;}
}
