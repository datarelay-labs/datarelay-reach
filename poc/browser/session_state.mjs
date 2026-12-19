// Encrypted at-rest native session state (O-04). Stores a Playwright storageState snapshot per member and site.
// AES-256-GCM with node:crypto; the member, site and origin are authenticated data, so a blob cannot be moved
// to another site or member. Contains no password: only what the browser itself holds after native sign-in.
import {createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import {statSync} from "node:fs";
import {chmod, mkdir, open, readFile, readdir, rename, rm} from "node:fs/promises";
import {join, resolve} from "node:path";

export const sessionStateFormat=Object.freeze({version:1,keyFile:"state.key",dataSuffix:".enc"});
const {version:VERSION,keyFile,dataSuffix}=sessionStateFormat;
const NONCE=12,TAG=16,KEY=32;
const maxUpstreamRetentionMs=48*60*60*1000;
export const maxStateBytes=8*1024*1024;
const siteIdPattern=/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u;
const fail=code=>Object.assign(Error("Session state "+code),{code});

const memberDirectory=member=>createHash("sha256").update(member,"utf8").digest("hex");
const associated=(member,siteId,origin)=>Buffer.from(["isoc-session-state-v"+VERSION,member,siteId,origin].join("\u0000"),"utf8");

function checkIdentity(member,siteId,origin){
 if(typeof member!=="string"||!member||member.length>512||!siteIdPattern.test(siteId??"")||
    typeof origin!=="string"||!origin||origin.length>2048)throw fail("INVALID_IDENTITY");
}

export function storedSessionExpiry(state,savedAt,now,maxAgeMs){
 const {upstreamExpiresAt}=state;
 if(Number.isFinite(upstreamExpiresAt)&&now>=upstreamExpiresAt)return "UPSTREAM_EXPIRED";
 const maxAge=Number.isFinite(upstreamExpiresAt)?maxUpstreamRetentionMs:maxAgeMs;
 return maxAge!==null&&now-savedAt>=maxAge?"EXPIRED":null;
}

// Remove cookies that already expired; keep session cookies (expires === -1) and everything else as captured.
export function pruneState(state,now=Date.now()){
 if(!state||typeof state!=="object"||Array.isArray(state))throw fail("INVALID_STATE");
 const cookies=(Array.isArray(state.cookies)?state.cookies:[]).filter(cookie=>
  cookie&&typeof cookie==="object"&&(cookie.expires===-1||cookie.expires===undefined||cookie.expires*1000>now));
 return {...state,cookies,origins:Array.isArray(state.origins)?state.origins:[]};
}

async function ensureDirectory(path){
 await mkdir(path,{recursive:true,mode:0o700});
 await chmod(path,0o700);
}

async function loadKey(path){
 try{
  const key=await readFile(path);
  if(key.length!==KEY)throw fail("INVALID_KEY");
  return key;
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

export async function createSessionStateStore({directory,key=null,clock=Date.now}={}){
 if(typeof directory!=="string"||!directory)throw fail("INVALID_DIRECTORY");
 const root=resolve(directory);
 await ensureDirectory(root);
 const secret=key===null?await loadKey(join(root,keyFile)):Buffer.from(key);
 if(secret.length!==KEY)throw fail("INVALID_KEY");
 const location=(member,siteId)=>join(root,memberDirectory(member),siteId+dataSuffix);

 async function save({member,siteId,origin,state}){
  checkIdentity(member,siteId,origin);
  const savedAt=clock();
  const plain=Buffer.from(JSON.stringify({savedAt,state:pruneState(state,savedAt)}),"utf8");
  if(plain.length>maxStateBytes)throw fail("TOO_LARGE");
  const nonce=randomBytes(NONCE);
  const cipher=createCipheriv("aes-256-gcm",secret,nonce,{authTagLength:TAG});
  cipher.setAAD(associated(member,siteId,origin));
  const body=Buffer.concat([Buffer.from([VERSION]),nonce,cipher.update(plain),cipher.final(),cipher.getAuthTag()]);
  const target=location(member,siteId);
  await ensureDirectory(join(root,memberDirectory(member)));
  const temporary=target+"."+randomBytes(6).toString("hex")+".tmp";
  const handle=await open(temporary,"wx",0o600);
  try{
   await handle.writeFile(body);
   await handle.sync();
  }finally{await handle.close();}
  try{await rename(temporary,target);}catch(error){await rm(temporary,{force:true});throw error;}
  return {savedAt};
 }

 // Returns {state, savedAt} or null. A blob that fails authentication, is unreadable, too old or already
 // expired is deleted, so the next use asks for native sign-in instead of retrying a dead session.
 // `report` (optional) receives one fixed word when nothing is returned (ABSENT, EXPIRED, EMPTY, INVALID_FORMAT) so a
 // journal can tell "never saved" from "saved and thrown away"; it never carries state and cannot break loading.
 async function load({member,siteId,origin,maxAgeMs=null,report=null}){
  checkIdentity(member,siteId,origin);
  const target=location(member,siteId);
  const why=reason=>{try{report?.(reason);}catch{}};
  let body;
  try{body=await readFile(target);}catch(error){if(error?.code==="ENOENT"){why("ABSENT");return null;}throw error;}
  let reason="INVALID_FORMAT";
  try{
   if(body.length<1+NONCE+TAG||body[0]!==VERSION)throw fail("INVALID_FORMAT");
   const nonce=body.subarray(1,1+NONCE),tag=body.subarray(body.length-TAG),data=body.subarray(1+NONCE,body.length-TAG);
   const decipher=createDecipheriv("aes-256-gcm",secret,nonce,{authTagLength:TAG});
   decipher.setAAD(associated(member,siteId,origin));
   decipher.setAuthTag(tag);
   const saved=JSON.parse(Buffer.concat([decipher.update(data),decipher.final()]).toString("utf8"));
   if(!Number.isFinite(saved?.savedAt)||!saved.state)throw fail("INVALID_FORMAT");
   const now=clock();
   const expired=storedSessionExpiry(saved.state,saved.savedAt,now,maxAgeMs);
   if(expired){reason=expired;throw fail(reason);}
   const state=pruneState(saved.state,now);
   if(!state.cookies.length&&!state.origins.length){reason="EMPTY";throw fail("EMPTY");}
   // A cookie the application itself gave a lifetime and that ran out while the state was stored is the application's own expiry,
   // not a defect of the restore; the count lets a failed restore be told apart from it.
   const stored=Array.isArray(saved.state.cookies)?saved.state.cookies.length:0;
   return {state,savedAt:saved.savedAt,expiredCookiesDropped:Math.max(0,stored-state.cookies.length)};
  }catch{
   await rm(target,{force:true});
   why(reason);
   return null;
  }
 }

 const remove=async({member,siteId})=>{
  checkIdentity(member,siteId,"-");
  await rm(location(member,siteId),{force:true});
 };
 const removeMember=async member=>{
  if(typeof member!=="string"||!member)throw fail("INVALID_IDENTITY");
  await rm(join(root,memberDirectory(member)),{recursive:true,force:true});
 };
 // Startup sweep: delete blobs whose site is no longer registered and leftover temporary files.
 async function sweep(registered){
  let removed=0;
  for(const entry of await readdir(root,{withFileTypes:true})){
   if(!entry.isDirectory())continue;
   const known=registered(entry.name);
   const dir=join(root,entry.name);
   for(const file of await readdir(dir)){
    const stale=file.endsWith(".tmp")||!file.endsWith(dataSuffix)||known instanceof Set&&!known.has(file.slice(0,-dataSuffix.length));
    if(stale){await rm(join(dir,file),{force:true});removed+=1;}
   }
  }
  return removed;
 }
 function exists({member,siteId}){
  checkIdentity(member,siteId,"-");
  try{return statSync(location(member,siteId)).isFile();}catch{return false;}
 }
 return Object.freeze({save,load,remove,removeMember,sweep,exists,directory:root});
}
