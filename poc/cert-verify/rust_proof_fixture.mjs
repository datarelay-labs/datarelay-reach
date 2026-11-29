// Actual child IPC with the existing trusted native binding; fixture only.
import {spawn} from "node:child_process";
import {fileURLToPath} from "node:url";
import {createProofCommands} from "./proof_commands.mjs";
const binary=fileURLToPath(new URL("../rust-core/target/debug/examples/native_channel_probe",import.meta.url));
export async function verifyRustProofFixture(binding){
 const commands=createProofCommands(binding);let child,timer,exited,readTask,failed=false;const seen=[];
 try{
  child=spawn(binary,[],{stdio:["pipe","pipe","ignore"],env:{LANG:"C"}});
  exited=new Promise(resolve=>{child.once("error",()=>resolve(false));child.once("close",code=>resolve(code===0));});
  child.stdin.on("error",()=>{failed=true;child.kill();});
  timer=setTimeout(()=>{failed=true;child.kill();},15000);
  readTask=(async()=>{let buffer="";for await(const chunk of child.stdout){
    buffer+=chunk.toString("ascii");if(buffer.length>64)throw Error("Unexpected proof framing");
    let i;while((i=buffer.indexOf("\n"))>=0){const cmd=buffer.slice(0,i);buffer=buffer.slice(i+1);
      if(seen.length>=3||cmd!==["status","current_user","dispose"][seen.length])throw Error("Unexpected proof command");seen.push(cmd);
      const result=await commands.command(cmd);if(child.exitCode!==null||child.killed)return;
      await new Promise((resolve,reject)=>child.stdin.write(result+"\n",e=>e?reject(e):resolve()));
    }
  }if(buffer)throw Error("Incomplete proof command");})().catch(()=>{failed=true;child.kill();});
  const ok=await exited;await readTask;
  return ok&&!failed&&seen.join(",")==="status,current_user,dispose";
 }finally{clearTimeout(timer);if(child&&child.exitCode===null)child.kill();await commands.dispose();}
}
