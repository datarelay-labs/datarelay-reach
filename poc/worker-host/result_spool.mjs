import {createHash,randomUUID} from "node:crypto";
import {constants} from "node:fs";
import {open,unlink,writeFile} from "node:fs/promises";
import {join} from "node:path";
import {MAX_PAYLOAD} from "../worker-protocol/codec.mjs";
import {decimal,object} from "./channel.mjs";

const mediaType="application/json";
const maxBytes=4*1024*1024;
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
