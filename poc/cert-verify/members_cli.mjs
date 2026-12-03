// Operator tool for the member roster of the central Gateway (D09).
// Each member gets an independent random invitation code. The plain code is
// printed once to the operator's terminal; only its SHA-256 is stored, in a
// 0600 file. There is no shared secret. Removing a member or rotating a code
// takes effect when the running Gateway receives SIGHUP (systemctl reload) or restarts;
// the member's running and pending connections are ended at that moment.
//
//   node poc/cert-verify/members_cli.mjs --members-file roster.json add alice
//   node poc/cert-verify/members_cli.mjs --members-file roster.json rotate alice
//   node poc/cert-verify/members_cli.mjs --members-file roster.json remove alice
//   node poc/cert-verify/members_cli.mjs --members-file roster.json list
import {randomBytes} from "node:crypto";
import {writeFile,rename,rm,access} from "node:fs/promises";
import {dirname,join} from "node:path";
import {pathToFileURL} from "node:url";
import {readRoster} from "./launcher.mjs";
import {hashInvitation} from "../mcp/member_channel.mjs";

const ID=/^[A-Za-z0-9._-]{1,64}$/u;
const emptyRoster=()=>({version:1,members:[],dp:{},captureSurfaces:[]});

async function load(path){
 try{await access(path);}catch{return emptyRoster();}
 const value=await readRoster(path);
 return {version:1,members:value.members.map(({id,codeHash})=>({id,codeHash})),
  dp:structuredClone(value.dp),captureSurfaces:[...value.captureSurfaces],
  ...(value.reviewedBrowserReads.length?{reviewedBrowserReads:structuredClone(value.reviewedBrowserReads)}:{})};
}
async function save(path,roster){
 const temporary=join(dirname(path),".roster-"+randomBytes(6).toString("hex")+".tmp");
 try{
  await writeFile(temporary,JSON.stringify(roster,null,2)+"\n",{mode:0o600,flag:"wx"});
  await rename(temporary,path);
 }catch(error){await rm(temporary,{force:true});throw error;}
}

export async function addMember(path,id,{rotate=false}={}){
 if(typeof id!=="string"||!ID.test(id))throw Error("Invalid member id");
 const roster=await load(path);
 const existing=roster.members.findIndex(member=>member.id===id);
 if(existing>=0&&!rotate)throw Error("Member already exists");
 if(existing<0&&rotate)throw Error("Member does not exist");
 if(roster.members.length>=(existing>=0?64:63))throw Error("Roster is full");
 const invitation=randomBytes(32).toString("base64url");
 const entry={id,codeHash:hashInvitation(invitation)};
 if(existing>=0)roster.members[existing]=entry;else roster.members.push(entry);
 await save(path,roster);
 return Object.freeze({id,invitation});
}

export async function removeMember(path,id){
 const roster=await load(path);
 const before=roster.members.length;
 roster.members=roster.members.filter(member=>member.id!==id);
 if(roster.members.length===before)return false;
 await save(path,roster);
 return true;
}

export async function listMembers(path){
 return (await load(path)).members.map(member=>member.id);
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [flag,path,command,id,...extra]=process.argv.slice(2);
 try{
  if(flag!=="--members-file"||!path||extra.length>0)throw Error("usage");
  if(command==="add"||command==="rotate"){
   const result=await addMember(path,id,{rotate:command==="rotate"});
   process.stdout.write("member: "+result.id+"\ninvitation (shown once, give it only to this member): "+result.invitation+"\n");
  }else if(command==="remove"){
   process.stdout.write((await removeMember(path,id))?"removed; send SIGHUP to the Gateway (or restart it) to apply\n":"no such member\n");
  }else if(command==="list"&&id===undefined){
   for(const member of await listMembers(path))process.stdout.write(member+"\n");
  }else throw Error("usage");
 }catch(error){
  process.stderr.write((error?.message==="usage"?"usage: --members-file FILE add|rotate|remove ID | list":String(error?.message??"failed").slice(0,120))+"\n");
  process.exit(1);
 }
}
