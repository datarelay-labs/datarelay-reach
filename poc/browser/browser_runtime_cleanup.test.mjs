import {test} from "node:test";
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {mkdir,mkdtemp,readFile,rm,stat,symlink,utimes,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {markBrowserProfile,ownerMarker,processStart,sweepStaleBrowserProfiles} from "./browser_runtime_cleanup.mjs";

const exists=async path=>{try{await stat(path);return true;}catch{return false;}};

test("sweep removes only dead, reused or abandoned browser profiles and spares live ones",async()=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-sweep-test-"));
 const outside=await mkdtemp(join(tmpdir(),"isoc-sweep-outside-"));
 try{
   const child=spawn(process.execPath,["-e",""]);
   const deadPid=await new Promise(resolve=>child.once("exit",()=>resolve(child.pid)));
   const ownStart=await processStart(process.pid);
   assert.match(ownStart,/^[0-9]+$/);
   assert.equal(await processStart(deadPid),null);
   const make=async(name,marker)=>{
     const dir=join(root,name);
     await mkdir(dir,{mode:0o700});
     await writeFile(join(dir,"Cookies"),"synthetic-cookie-store");
     if(marker!==null)await writeFile(join(dir,ownerMarker),marker);
     return dir;
   };
   const live=await make("isoc-playwright-Live01",process.pid+" "+ownStart);
   const dead=await make("isoc-playwright-Dead01",deadPid+" 123456");
   const reused=await make("isoc-playwright-Reuse1",process.pid+" "+(Number(ownStart)+1));
   const garbage=await make("isoc-playwright-Garbg1","not a marker");
   const young=await make("isoc-playwright-Young1",null);
   const abandoned=await make("isoc-relay-Aband1",null);
   const old=new Date(Date.now()-10*60*1000);
   await utimes(abandoned,old,old);
   await utimes(garbage,old,old);
   const unrelated=await make("other-directory",deadPid+" 1");
   const lookalike=await make("isoc-playwright-toolong-name",deadPid+" 1");
   await writeFile(join(outside,"keep.txt"),"outside target");
   await symlink(outside,join(root,"isoc-playwright-Link01"));

   const removed=(await sweepStaleBrowserProfiles({root})).sort();
   assert.deepEqual(removed,["isoc-playwright-Dead01","isoc-playwright-Garbg1","isoc-playwright-Reuse1","isoc-relay-Aband1"]);
   for(const dir of [live,young,unrelated,lookalike])assert.equal(await exists(dir),true,dir);
   for(const dir of [dead,reused,garbage,abandoned])assert.equal(await exists(dir),false,dir);
   // A link is never followed or removed.
   assert.equal(await readFile(join(outside,"keep.txt"),"utf8"),"outside target");
   assert.equal(await exists(join(root,"isoc-playwright-Link01")),true);
   // A second pass has nothing left to do, and a missing root is not an error.
   assert.deepEqual(await sweepStaleBrowserProfiles({root}),[]);
   assert.deepEqual(await sweepStaleBrowserProfiles({root:join(root,"absent")}),[]);
 }finally{
   await rm(root,{recursive:true,force:true});
   await rm(outside,{recursive:true,force:true});
 }
});

test("a marked profile belongs to this process and is private",async()=>{
 const root=await mkdtemp(join(tmpdir(),"isoc-mark-test-"));
 try{
   const dir=join(root,"isoc-playwright-Mark01");
   await mkdir(dir,{mode:0o700});
   await markBrowserProfile(dir);
   const marker=join(dir,ownerMarker);
   assert.equal((await readFile(marker,"utf8")).trim(),process.pid+" "+await processStart(process.pid));
   assert.equal((await stat(marker)).mode&0o777,0o600);
   await assert.rejects(markBrowserProfile(dir),/EEXIST/);
   assert.deepEqual(await sweepStaleBrowserProfiles({root}),[]);
   assert.equal(await processStart("../../etc/passwd"),null);
 }finally{await rm(root,{recursive:true,force:true});}
});

test("a profile stays when its owner cannot be inspected",async t=>{
 const root=await mkdtemp(join(tmpdir(),"owner-"));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const dir=await mkdtemp(join(root,"isoc-files-"));
 await writeFile(join(dir,ownerMarker),"123 456\n");
 for(const code of ["EACCES","EIO","ENOENT","ESRCH"]){
  const read=async()=>{throw Object.assign(Error(code),{code});};
  const start=pid=>processStart(pid,read);
  if(["ENOENT","ESRCH"].includes(code))assert.equal(await start(process.pid),null);
  else{
   await assert.rejects(start(process.pid),{code});
   assert.deepEqual(await sweepStaleBrowserProfiles({root,start}),[]);
   assert.ok(await exists(dir));
  }
 }
});
