// Encrypted at-rest state of the OAuth enrollment provider, so a normal service restart does not end every connector.
// One file, AES-256-GCM (node:crypto), the file format version is authenticated data. It holds sha256 digests of refresh
// tokens and grant metadata only: no token, no access token, no retry result. The file is private (0600) in a private
// directory (0700), written to a temporary file and renamed, and a file that fails authentication or validation is deleted
// so the service starts empty instead of trusting it.
import {createCipheriv,createDecipheriv,randomBytes} from "node:crypto";
import {chmod,mkdir,open,readFile,readdir,rename,rm} from "node:fs/promises";
import {join,resolve} from "node:path";

export const oauthGrantStateFormat=Object.freeze({version:1,keyFile:"oauth-grants.key",dataFile:"oauth-grants.enc"});
const {version:VERSION,keyFile,dataFile}=oauthGrantStateFormat;
const NONCE=12,TAG=16,KEY=32,MAX_BYTES=8*1024*1024;
const AAD=Buffer.from("isoc-oauth-grants-v"+VERSION,"utf8");
const MAX_CLIENTS=64,MAX_GRANTS=32,MAX_REFRESH=256,MAX_SPENT=32*256;
const digestPattern=/^[a-f0-9]{64}$/u,idPattern=/^[\x21-\x7e]{1,2048}$/u;
const fail=code=>Object.assign(Error("OAuth grant state "+code),{code});
const natural=value=>Number.isSafeInteger(value)&&value>=0;
const list=(value,max)=>{if(!Array.isArray(value)||value.length>max)throw fail("INVALID_FORMAT");return value;};
const plain=value=>value!==null&&typeof value==="object"&&!Array.isArray(value);
// Exactly these keys, plus any of the optional ones (a key that is undefined is dropped by JSON, so it may be absent).
const exact=(value,keys,optional=[])=>{if(!plain(value)||!keys.every(key=>Object.hasOwn(value,key))||Object.keys(value).some(key=>!keys.includes(key)&&!optional.includes(key)))throw fail("INVALID_FORMAT");return value;};

// Strict shape check: anything unexpected makes the whole file unusable, never partially trusted.
function validate(snapshot){
 exact(snapshot,["clients","grants","refresh","savedAt","spent"]);
 if(!natural(snapshot.savedAt))throw fail("INVALID_FORMAT");
 const clients=list(snapshot.clients,MAX_CLIENTS).map(entry=>{
  exact(entry,["metadata","lastUsed"]);
  const m=exact(entry.metadata,["client_id","redirect_uris"],["client_id_issued_at"]);
  if(typeof m.client_id!=="string"||!idPattern.test(m.client_id)||!(m.client_id_issued_at===undefined||natural(m.client_id_issued_at))||
     !natural(entry.lastUsed)||!list(m.redirect_uris,4).every(uri=>typeof uri==="string"&&uri.length<=2048))throw fail("INVALID_FORMAT");
  return {metadata:{client_id:m.client_id,...(m.client_id_issued_at===undefined?{}:{client_id_issued_at:m.client_id_issued_at}),redirect_uris:[...m.redirect_uris]},lastUsed:entry.lastUsed};
 });
 const grants=list(snapshot.grants,MAX_GRANTS).map(entry=>{
  exact(entry,["id","client","expires","hard"],["extra"]);
  if(typeof entry.id!=="string"||!idPattern.test(entry.id)||typeof entry.client!=="string"||!idPattern.test(entry.client)||!natural(entry.expires)||!natural(entry.hard)||!(entry.extra===undefined||typeof entry.extra==="string"&&entry.extra.length>=1&&entry.extra.length<=512))throw fail("INVALID_FORMAT");
  return {id:entry.id,client:entry.client,expires:entry.expires,hard:entry.hard,...(entry.extra===undefined?{}:{extra:entry.extra})};
 });
 const refresh=list(snapshot.refresh,MAX_REFRESH).map(entry=>{
  exact(entry,["digest","owner","client","expires"]);
  if(!digestPattern.test(entry.digest)||typeof entry.owner!=="string"||typeof entry.client!=="string"||!natural(entry.expires))throw fail("INVALID_FORMAT");
  return {digest:entry.digest,owner:entry.owner,client:entry.client,expires:entry.expires};
 });
 const spent=list(snapshot.spent,MAX_SPENT).map(entry=>{
  exact(entry,["digest","owner","client","at"]);
  if(!digestPattern.test(entry.digest)||typeof entry.owner!=="string"||typeof entry.client!=="string"||!natural(entry.at))throw fail("INVALID_FORMAT");
  return {digest:entry.digest,owner:entry.owner,client:entry.client,at:entry.at};
 });
 return {savedAt:snapshot.savedAt,clients,grants,refresh,spent};
}

async function ensureDirectory(path){
 await mkdir(path,{recursive:true,mode:0o700});
 await chmod(path,0o700);
}

async function loadKey(path){
 try{
  const key=await readFile(path);
  if(key.length===KEY)return key;
  // A key file that is not complete (a crash between creating and writing it) protects nothing yet: replace it. Any state
  // written under the lost key then fails authentication and is discarded, never trusted.
  if(key.length>=KEY)throw fail("INVALID_KEY");
  await rm(path,{force:true});
 }catch(error){
  if(error?.code!=="ENOENT")throw error;
 }
 const key=randomBytes(KEY);
 let handle;
 try{
  handle=await open(path,"wx",0o600);
  await handle.writeFile(key);
 }catch(error){
  if(error?.code==="EEXIST")return loadKey(path);
  throw error;
 }finally{await handle?.close();}
 return key;
}

export async function createGrantStore({directory,key=null,clock=Date.now}={}){
 if(typeof directory!=="string"||!directory)throw fail("INVALID_DIRECTORY");
 const root=resolve(directory);
 await ensureDirectory(root);
 const secret=key===null?await loadKey(join(root,keyFile)):Buffer.from(key);
 if(secret.length!==KEY)throw fail("INVALID_KEY");
 const target=join(root,dataFile);
 // Leftovers of a write that did not finish.
 for(const name of await readdir(root))if(name.startsWith(dataFile+".")&&name.endsWith(".tmp"))await rm(join(root,name),{force:true});

 async function save(snapshot){
  const checked=validate({...snapshot,savedAt:clock()});
  const plain=Buffer.from(JSON.stringify(checked),"utf8");
  if(plain.length>MAX_BYTES)throw fail("TOO_LARGE");
  const nonce=randomBytes(NONCE);
  const cipher=createCipheriv("aes-256-gcm",secret,nonce,{authTagLength:TAG});
  cipher.setAAD(AAD);
  const body=Buffer.concat([Buffer.from([VERSION]),nonce,cipher.update(plain),cipher.final(),cipher.getAuthTag()]);
  const temporary=target+"."+randomBytes(6).toString("hex")+".tmp";
  const handle=await open(temporary,"wx",0o600);
  try{
   try{
    await handle.writeFile(body);
    await handle.sync();
   }finally{await handle.close();}
   await rename(temporary,target);
  }catch(error){await rm(temporary,{force:true});throw error;}
  // The rename itself must survive a power loss, or an older copy could reappear.
  try{const directoryHandle=await open(root,"r");try{await directoryHandle.sync();}finally{await directoryHandle.close();}}catch{}
 }

 // {snapshot,reason}: snapshot is null when there is nothing usable; reason is ABSENT (no file) or REJECTED (file deleted).
 async function load(){
  let body;
  try{body=await readFile(target);}catch(error){if(error?.code==="ENOENT")return {snapshot:null,reason:"ABSENT"};throw error;}
  try{
   if(body.length<1+NONCE+TAG||body[0]!==VERSION)throw fail("INVALID_FORMAT");
   const nonce=body.subarray(1,1+NONCE),tag=body.subarray(body.length-TAG),data=body.subarray(1+NONCE,body.length-TAG);
   const decipher=createDecipheriv("aes-256-gcm",secret,nonce,{authTagLength:TAG});
   decipher.setAAD(AAD);
   decipher.setAuthTag(tag);
   const snapshot=validate(JSON.parse(Buffer.concat([decipher.update(data),decipher.final()]).toString("utf8")));
   return {snapshot,reason:"LOADED"};
  }catch{
   await rm(target,{force:true});
   return {snapshot:null,reason:"REJECTED"};
  }
 }

 const clear=async()=>{await rm(target,{force:true});};
 return Object.freeze({save,load,clear,directory:root});
}
