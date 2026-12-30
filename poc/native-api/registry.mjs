import {createHash} from "node:crypto";

// Trusted, code-defined descriptors only. This registry is not a discovery/promotion API.
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;
const canonical=value=>{
 if(value===null||typeof value==="string"||typeof value==="boolean")return value;
 if(typeof value==="number"&&Number.isFinite(value))return value;
 if(Array.isArray(value))return Object.freeze(value.map(canonical));
 if(!plain(value))throw Error("Invalid descriptor JSON");
 return Object.freeze(Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])])));
};
const schema=value=>plain(value)&&Object.keys(value).length>0;
const operationId=/^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/u;
const helperId=/^[a-z][a-z0-9_]*$/u;

export function createNativeRegistry(operations,helpers){
 if(!Array.isArray(operations)||!Array.isArray(helpers))throw Error("Invalid native catalog");
 // Keep the published JSON property/array order for the existing MCP contract digest.
 // Canonicalize only the revision hash, not the public representation.
 const snapshot=value=>{canonical(value);return deepFreeze(JSON.parse(JSON.stringify(value)));};
 const ops=snapshot(operations),tools=snapshot(helpers);
 const byId=new Map(),byHelper=new Map();
 for(const entry of ops){
  const op=entry?.operation;
  if(!plain(entry)||!plain(op)||typeof op.operation_id!=="string"||!operationId.test(op.operation_id)||
     typeof op.summary!=="string"||!op.summary||typeof op.area!=="string"||!op.area||
     !["read","write"].includes(op.effect)||op.risk_class!==`ordinary_${op.effect}`||op.native_auth_required!==true||
     !schema(entry.parameters)||!schema(entry.result_schema)||byId.has(op.operation_id))throw Error("Invalid or duplicate native operation");
  byId.set(op.operation_id,entry);
 }
 for(const tool of tools){
  if(!plain(tool)||typeof tool.operation!=="string"||!helperId.test(tool.operation)||tool.name!==`native_${tool.operation}`||
     typeof tool.description!=="string"||!tool.description||!schema(tool.inputSchema)||byHelper.has(tool.name))throw Error("Invalid or duplicate native helper");
  byHelper.set(tool.name,tool);
 }
 const revision=createHash("sha256").update(JSON.stringify(canonical({operations:ops,helpers:tools}))).digest("hex");
 return Object.freeze({revision,operations:ops,helpers:tools,
  operation:(id,pinnedRevision)=>pinnedRevision===revision?byId.get(id):undefined,
  helper:(name,pinnedRevision)=>pinnedRevision===revision?byHelper.get(name):undefined});
}
function deepFreeze(value){
 if(value&&typeof value==="object"){
  for(const child of Object.values(value))deepFreeze(child);
  Object.freeze(value);
 }
 return value;
}
