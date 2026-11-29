// Stdio client bridge for a trusted same-UID local Unix socket.
// No arbitrary TCP destination, DP session export, or credential arguments.
import net from "node:net";
import {verifySocket} from "./private_socket.mjs";
let socket;
function stop(code){
 process.exitCode=code;
 if(socket){process.stdin.unpipe(socket);socket.destroy();}
 process.stdin.pause();
}
try{
 if(process.argv.length!==3||process.getuid()===0)throw Error("Invalid local attach");
 const path=await verifySocket(process.argv[2]);
 socket=net.createConnection(path);
 socket.once("connect",()=>{process.stdin.pipe(socket);socket.pipe(process.stdout);});
 socket.once("error",()=>{process.stderr.write("Private MCP connection failed.\n");stop(1);});
 socket.once("close",()=>{process.stdin.unpipe(socket);process.stdin.pause();});
 process.stdout.once("error",()=>stop(1));
 process.stdin.once("error",()=>stop(1));
 for(const sig of ["SIGINT","SIGTERM","SIGHUP"])process.once(sig,()=>stop(0));
}catch{process.stderr.write("Private MCP attachment rejected.\n");stop(1);}
