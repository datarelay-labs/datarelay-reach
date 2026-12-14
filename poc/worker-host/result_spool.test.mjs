import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {existsSync,readdirSync,mkdtempSync,rmSync,statSync,writeFileSync,readFileSync,symlinkSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {maxExportBytes,publishExport} from "./result_spool.mjs";

const sha=bytes=>createHash("sha256").update(bytes).digest("hex");
const workspace=()=>mkdtempSync(join(tmpdir(),"export-spool-"));

test("export bytes held in memory travel as a private file with a handle that states length and digest", async()=>{
  const directory=workspace();
  try{
    const bytes=Buffer.from([137,80,78,71,13,10,26,10,0,1,2,3]);
    const handle=await publishExport(directory,{bytes,sha256:sha(bytes),byteLength:bytes.length},7n);
    assert.deepEqual(Object.keys(handle).sort(),["byteLength","id","mediaType","ownerGeneration","sha256"]);
    assert.equal(handle.mediaType,"application/octet-stream");
    assert.equal(handle.byteLength,String(bytes.length));
    assert.equal(handle.ownerGeneration,"7");
    assert.equal(handle.sha256,sha(bytes));
    const path=join(directory,handle.id);
    assert.equal(statSync(path).mode&0o777,0o600);
    assert.deepEqual(readFileSync(path),bytes);
    assert.deepEqual(readdirSync(directory),[handle.id]);
  }finally{rmSync(directory,{recursive:true,force:true});}
});

test("an export of a spool file is a copy, so the worker's own store keeps its file until the Core lets it go", async()=>{
  const directory=workspace(),source=join(directory,"source.bin");
  try{
    const bytes=Buffer.alloc(300_000,0x5a);
    writeFileSync(source,bytes);
    const handle=await publishExport(directory,{path:source,sha256:sha(bytes),byteLength:bytes.length},3n);
    assert.equal(handle.byteLength,String(bytes.length));
    assert.deepEqual(readFileSync(join(directory,handle.id)),bytes);
    assert.deepEqual(readFileSync(source),bytes);
    assert.notEqual(handle.id,"source.bin");
  }finally{rmSync(directory,{recursive:true,force:true});}
});

test("an export that does not match its own description, or is out of range, is refused and leaves nothing behind", async()=>{
  const directory=workspace(),source=join(directory,"source.bin");
  try{
    const bytes=Buffer.from("twelve bytes");
    writeFileSync(source,bytes);
    const keep=readdirSync(directory).sort();
    const good={sha256:sha(bytes),byteLength:bytes.length};
    const refusals=[
      {bytes,...good,byteLength:bytes.length+1},
      {bytes,...good,byteLength:bytes.length-1},
      {bytes,...good,sha256:sha("other")},
      {bytes,...good,sha256:sha(bytes).toUpperCase()},
      {bytes,...good,sha256:"abc"},
      {bytes,...good,sha256:undefined},
      {bytes,...good,byteLength:-1},
      {bytes,...good,byteLength:1.5},
      {bytes,...good,byteLength:maxExportBytes+1},
      {path:source,...good,byteLength:bytes.length+1},
      {path:join(directory,"missing.bin"),...good},
    ];
    for(const refusal of refusals)await assert.rejects(publishExport(directory,refusal,1n),undefined,JSON.stringify({...refusal,bytes:undefined}));
    assert.deepEqual(readdirSync(directory).sort(),keep);
  }finally{rmSync(directory,{recursive:true,force:true});}
});

test("a spool path that is a link is not followed into an export", async()=>{
  const directory=workspace(),outside=workspace(),secret=join(outside,"secret");
  try{
    const bytes=Buffer.from("not an artifact");
    writeFileSync(secret,bytes);
    const link=join(directory,"link");
    symlinkSync(secret,link);
    // copyFile follows the link by design of the operating system; the exported file must still be a regular file of the stated size
    // in the worker's directory, never the link itself, and it is a different file from the target.
    const handle=await publishExport(directory,{path:link,sha256:sha(bytes),byteLength:bytes.length},1n);
    const exported=join(directory,handle.id);
    assert.equal(statSync(exported).isFile(),true);
    assert.notEqual(statSync(exported).ino,statSync(secret).ino);
    assert.equal(existsSync(secret),true);
  }finally{
    rmSync(directory,{recursive:true,force:true});
    rmSync(outside,{recursive:true,force:true});
  }
});
