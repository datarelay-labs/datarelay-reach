import {createHash,randomUUID} from "node:crypto";
import {constants} from "node:fs";
import {copyFile,open,unlink,writeFile} from "node:fs/promises";
import {join} from "node:path";
import {MAX_PAYLOAD} from "../worker-protocol/codec.mjs";
import {decimal,object} from "./channel.mjs";

const mediaType="application/json";
const maxBytes=4*1024*1024;
const fileMediaType="application/octet-stream";
// The largest artifact the Core takes over in one export: the per-file limit of the artifact store.
export const maxExportBytes=320*1024*1024;
const digest=bytes=>createHash("sha256").update(bytes).digest("hex");

export async function publishResult(directory,result,generation,maxPayload=MAX_PAYLOAD){
 const payload={status:"OK",result};
 if(Buffer.byteLength(JSON.stringify(payload))<=maxPayload)return payload;
 const bytes=Buffer.from(JSON.stringify(result));
 if(bytes.length>maxBytes)throw Error("Result exceeds spool capacity");
 const id=randomUUID();
 const response={status:"OK",spool:{id,sha256:digest(bytes),byteLength:String(bytes.length),mediaType,ownerGeneration:String(generation)}};
 if(Buffer.byteLength(JSON.stringify(response))>maxPayload)throw Error("Result handle exceeds frame limit");
 await writeFile(join(directory,id),bytes,{mode:0o600,flag:"wx"});
 return response;
}

export async function readResult(directory,spool,generation,discard){
 if(!directory||!object(spool)||typeof spool.id!=="string"||
    !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(spool.id)||
    spool.ownerGeneration!==String(generation)||spool.mediaType!==mediaType||
    !decimal(spool.byteLength)||BigInt(spool.byteLength)>BigInt(maxBytes)||
    typeof spool.sha256!=="string"||!/^([0-9a-f]{64})$/u.test(spool.sha256))throw Error("Invalid result handle");
 const path=join(directory,spool.id);
 try{
   if(discard)return;
   const file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
   try{
     const stat=await file.stat(),size=Number(spool.byteLength);
     if(!stat.isFile()||stat.uid!==process.getuid()||stat.size!==size)throw Error("Invalid result file");
     const bytes=Buffer.alloc(size+1);
     const {bytesRead}=await file.read(bytes,0,bytes.length,0);
     if(bytesRead!==size||digest(bytes.subarray(0,size))!==spool.sha256)throw Error("Invalid result digest");
     const result=JSON.parse(bytes.subarray(0,size).toString("utf8"));
     if(!object(result))throw Error("Invalid result");
     return result;
   }finally{await file.close();}
 }finally{await unlink(path).catch(()=>{});}
}

// An artifact the Core takes over: the bytes (a capture held in memory) or the path of a spool file travel as a file in the
// worker's private directory plus a small handle; nothing is encoded and no copy passes through a frame. The Core reads the
// file once, verifies length and digest while it takes it over, and deletes it.
export async function publishExport(directory,{bytes,path,sha256,byteLength},generation){
 if(!Number.isSafeInteger(byteLength)||byteLength<0||byteLength>maxExportBytes||typeof sha256!=="string"||!/^[0-9a-f]{64}$/u.test(sha256))
   throw Error("Invalid export");
 const id=randomUUID(),target=join(directory,id);
 try{
   if(bytes){
     if(bytes.length!==byteLength||digest(bytes)!==sha256)throw Error("Invalid export bytes");
     await writeFile(target,bytes,{mode:0o600,flag:"wx"});
   }else{
     await copyFile(path,target,constants.COPYFILE_EXCL);
     const file=await open(target,constants.O_RDONLY|constants.O_NOFOLLOW);
     try{
       const stat=await file.stat();
       if(!stat.isFile()||stat.size!==byteLength)throw Error("Invalid export file");
     }finally{await file.close();}
   }
 }catch(error){
   await unlink(target).catch(()=>{});
   throw error;
 }
 return {id,sha256,byteLength:String(byteLength),mediaType:fileMediaType,ownerGeneration:String(generation)};
}

// A file the Core lends to the worker: the Core writes it into the worker's private directory and names it by a handle.
// The worker checks the handle and the file's kind, owner and length, and hands the path to the artifact store, which
// verifies the digest while it takes the file over. A handle that parsed but whose file is not what it states removes the
// file; a handle that did not parse names nothing.
export async function takeImport(directory,handle,generation){
 const parsed=object(handle)&&typeof handle.id==="string"&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(handle.id);
 if(!directory||!parsed)throw Error("Invalid import handle");
 const path=join(directory,handle.id);
 try{
   if(handle.ownerGeneration!==String(generation)||handle.mediaType!==fileMediaType||!decimal(handle.byteLength)||BigInt(handle.byteLength)>BigInt(maxExportBytes)||
      typeof handle.sha256!=="string"||!/^([0-9a-f]{64})$/u.test(handle.sha256))throw Error("Invalid import handle");
   const file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
   try{
     const stat=await file.stat();
     if(!stat.isFile()||stat.uid!==process.getuid()||stat.size!==Number(handle.byteLength))throw Error("Invalid import file");
   }finally{await file.close();}
   return path;
 }catch(error){
   await unlink(path).catch(()=>{});
   throw error;
 }
}
