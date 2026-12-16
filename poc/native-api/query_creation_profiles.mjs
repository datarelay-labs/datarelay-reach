// Reviewed build-bound capability profiles only. Empty production registry
// is intentional until real DP compound write/readback evidence is reviewed.
import {readFileSync} from "node:fs";
import {createQueryCompiler} from "./query_model.mjs";
const entries=JSON.parse(readFileSync(new URL("./query_creation_profiles.json",import.meta.url),"utf8"));
const compilers=new Map();
for(const {revision,profile} of entries){
 const compiler=createQueryCompiler(profile);
 if(compiler.revision!==revision||compilers.has(profile.build))throw Error("Invalid creation profile registry");
 compilers.set(profile.build,compiler);
}
export function compileCreationQuery(parameters,build){
 if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
    Reflect.ownKeys(parameters).length!==3||!["name","expression","profile_revision"].every(k=>Object.hasOwn(parameters,k))||
    typeof parameters.name!=="string"||!/^[A-Za-z0-9_. -]{1,256}$/u.test(parameters.name)||
    !parameters.name.trim()||parameters.name!==parameters.name.trim()||
    typeof parameters.profile_revision!=="string"||!/^[a-f0-9]{64}$/u.test(parameters.profile_revision))return null;
 const compiler=compilers.get(build);
 if(!compiler||compiler.revision!==parameters.profile_revision)return null;
 try{
  if(Buffer.byteLength(JSON.stringify(parameters))>8192)return null;
  const conditions=compiler.compile(parameters.expression,parameters.profile_revision);
  if(Buffer.byteLength(JSON.stringify(conditions))>16384)return null;
  return {revision:compiler.revision,conditions};
 }catch{return null;}
}

export function verifyCreationQuery(parameters,build,observed){
 const planned=compileCreationQuery(parameters,build);
 if(!planned)return false;
 try{return compilers.get(build).verifyReadback(parameters.expression,observed,planned.revision).status==="match";}
 catch{return false;}
}

// A build-specific creation profile alone does not qualify historical reads.
// Every admitted predicate also needs an independent sample witness.
export function compileHistoricalQuery(observed,build,revision){
 const compiler=compilers.get(build);
 if(!compiler||compiler.revision!==revision)return null;
 try{
  if(Buffer.byteLength(JSON.stringify(observed))>16384)return null;
  const expression=compiler.decode(observed,revision);
  if(!expression||compiler.verifyReadback(expression,observed,revision).status!=="match")return null;
  if(!observed.conditions.every(b=>b.conditions.every(l=>!Object.hasOwn(l,'caseSensitive')&&l.value.length===1&&
    ((l.field==="event_type"&&l.type==="string"&&l.op==="=="&&typeof l.value[0]==="string"&&!!l.value[0].trim())||
     (l.field==="score"&&l.type==="number"&&l.op===">="&&Number.isFinite(l.value[0]))))))return null;
  return {revision,conditions:structuredClone(observed)};
 }catch{return null;}
}
