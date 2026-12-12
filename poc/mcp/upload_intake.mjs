// Trusted in-process multipart preparation. No network, filesystem access,
// authentication, product validation, approval or write dispatch occurs here.
import {createHash} from "node:crypto";
const MAX_FILE=1024*1024,MAX_TOTAL=2*MAX_FILE;
const id=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
const text=v=>typeof v==="string"&&v.length>0&&Buffer.byteLength(v)<=128&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
const exact=(v,keys)=>v&&Object.getPrototypeOf(v)===Object.prototype&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const sha=bytes=>createHash("sha256").update(bytes).digest("hex");
function invalid(){const e=Error("Invalid upload intake");e.code="INVALID_UPLOAD_INTAKE";throw e;}
function file(input,expectedExtension,parseJson=false){
 if(!exact(input,["name","bytes"])||typeof input.name!=="string"||input.name.length>128||
   !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(input.name)||input.name.includes("..")||
   !Buffer.isBuffer(input.bytes)||input.bytes.length<1||input.bytes.length>MAX_FILE)invalid();
 const dot=input.name.lastIndexOf(".");
 const ext=dot<0?"":input.name.slice(dot);
 if(ext!==expectedExtension)invalid();
 const bytes=Buffer.from(input.bytes);
 let content;
 try{content=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes);}catch{invalid();}
 if(!content.trim()||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufeff]/u.test(content))invalid();
 if(parseJson){
   let value;try{value=JSON.parse(content);}catch{invalid();}
   if(!value||typeof value!=="object"||Array.isArray(value))invalid();
 }
 return {name:input.name,ext,bytes,sha256:sha(bytes),parseJson};
}
// The gateway's conservative intake limits are NOT verified product limits.
// File format is an intake check only, never Ruby/CONF/IDS grammar safety.
export function prepareUpload(input){
 const kind=input?.kind;
 const parser=kind==="parser.legacy.create";
 if(!(parser||kind==="ids.custom.upload")||
   !exact(input,parser?["kind","cust_id","parser_name","version","files"]:["kind","files"])||
   !Array.isArray(input.files)||input.files.length!==(parser?2:1))invalid();
 if(parser&&(!id(input.cust_id)||!text(input.parser_name)||!text(input.version)))invalid();
 const files=[];
 for(let index=0;index<input.files.length;index++){
   if(!Object.hasOwn(input.files,index))invalid();
   const artifact=input.files[index];
   // The 7.0 upload guide specifies JSON content. The deployed legacy
   // service expects the multipart name to be the bare parser name.
   const main=parser&&artifact?.name===input.parser_name;
   if(parser&&!main&&artifact?.name!==`${input.parser_name}.conf`)invalid();
   files.push(file(artifact,parser?(main?"":".conf"):".rules",main));
 }
 files.sort((a,b)=>a.ext.localeCompare(b.ext,"en"));
 if(new Set(files.map(f=>f.ext)).size!==files.length||files.reduce((n,f)=>n+f.bytes.length,0)>MAX_TOTAL)invalid();
 const fields=Object.freeze(parser?{cust_id:input.cust_id,parser_name:input.parser_name,version:input.version}:{});
 const metadata=Object.freeze(files.map(f=>Object.freeze({name:f.name,bytes:f.bytes.length,sha256:f.sha256})));
 const digest=sha(JSON.stringify({kind,fields,files:metadata}));
 const manifest=Object.freeze({kind,fields,files:metadata,sha256:digest,product_validation:"NOT_RUN",write_status:"NOT_RUN"});
 let disposed=false;
 return Object.freeze({manifest,
   // Trusted assembly only. The caller still must establish native identity,
   // exact tenant scope, product validation and any required human approval.
   // Checking an expected digest binds bytes, filenames and form fields but
   // cannot grant approval. No target path or arbitrary multipart fields.
   multipart(expectedDigest){
     if(disposed||expectedDigest!==digest)invalid();
     const form=new FormData();
     for(const [k,v] of Object.entries(fields))form.append(k,v);
     for(const f of files)form.append("file",new Blob([f.bytes],{type:f.parseJson?"application/json":"text/plain"}),f.name);
     return form;
   },
   dispose(){if(!disposed){disposed=true;for(const f of files)f.bytes.fill(0);}}
 });
}
