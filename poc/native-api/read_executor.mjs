// Native API read execution contract. The composition root supplies a standard
// JSON Schema compiler and an already-authorized worker transport. No login,
// network route, session export, effect dispatch, or retry is owned here.
const plain=v=>v!==null&&typeof v==="object"&&Object.getPrototypeOf(v)===Object.prototype;
const failures=new Set(["AUTH_REQUIRED","FORBIDDEN","ACCOUNT_RESTRICTED","TENANT_UNCONFIRMED","NOT_FOUND","NOT_OBSERVED","UPSTREAM_ERROR","UPSTREAM_TIMEOUT","LIMIT_EXCEEDED","CONTROL_NOT_READY","HUMAN_CONTROL","SESSION_GONE","INVALID_INPUT","ROUTE_UNAVAILABLE","BROWSER_BUSY","CANCELLED","REVISION_CHANGED"]);
const fixed=status=>({status});

function snapshot(value,parents=new Set()){
 if(value===null||typeof value==="string"||typeof value==="boolean"||typeof value==="number"&&Number.isFinite(value))return value;
 if(!plain(value)&&!Array.isArray(value)||parents.has(value))throw Error("Non-JSON value");
 parents.add(value);
 try{
  if(Array.isArray(value)){
   if(Reflect.ownKeys(value).length!==value.length+1)throw Error("Non-JSON array");
   const out=[];
   for(let i=0;i<value.length;i++){
    const d=Object.getOwnPropertyDescriptor(value,String(i));
    if(!d||!d.enumerable||!Object.hasOwn(d,"value"))throw Error("Non-JSON array");
    out.push(snapshot(d.value,parents));
   }
   return Object.freeze(out);
  }
  const entries=Reflect.ownKeys(value).map(key=>{
   const d=Object.getOwnPropertyDescriptor(value,key);
   if(typeof key!=="string"||!d.enumerable||!Object.hasOwn(d,"value"))throw Error("Non-JSON property");
   return [key,snapshot(d.value,parents)];
  });
  return Object.freeze(Object.fromEntries(entries));
 }finally{parents.delete(value);}
}

export function compileNativeContracts(registry,compile){
 if(typeof compile!=="function")throw Error("Schema compiler required");
 const operations=new Map(),helpers=new Map();
 const validator=schema=>{
  const check=compile(schema);
  if(typeof check!=="function")throw Error("Invalid schema compiler");
  return check;
 };
 for(const op of registry.operations)operations.set(op.operation.operation_id,Object.freeze({
  input:validator(op.parameters),output:validator(op.result_schema)
 }));
 for(const tool of registry.helpers)helpers.set(tool.name,validator(tool.inputSchema));
 return Object.freeze({revision:registry.revision,
  operation:(id,revision)=>revision===registry.revision?operations.get(id):undefined,
  helper:(id,revision)=>revision===registry.revision?helpers.get(id):undefined});
}

export function createNativeReadExecutor({registry,contracts,handlers,dispatch}){
 if(registry.revision!==contracts.revision||typeof dispatch!=="function"||!plain(handlers))throw Error("Invalid read composition");
 const revision=registry.revision,definitions=new Map();
 for(const [id,handler] of Object.entries(handlers)){
  if(registry.operation(id,revision)?.operation.effect!=="read"||typeof handler?.checkInput!=="function"||typeof handler?.checkResult!=="function")throw Error("Unverified read handler");
  definitions.set(id,Object.freeze({checkInput:handler.checkInput,checkResult:handler.checkResult}));
 }
 return Object.freeze({revision,async execute(id,input,pinnedRevision){
  if(pinnedRevision!==revision)return fixed("REVISION_CHANGED");
  const handler=definitions.get(id),contract=contracts.operation(id,revision);
  if(!handler||!contract)return fixed("UNVERIFIED_OPERATION");
  let args;
  try{
   if(!plain(input))return fixed("INVALID_INPUT");
   args=snapshot(input);
   if(!contract.input(args)||!handler.checkInput(args))return fixed("INVALID_INPUT");
  }catch{return fixed("INVALID_INPUT");}
  try{
   // The transport must establish current identity/lease and use the selected
   // reviewed operation only; this layer must not turn a denial into fallback.
   const result=await dispatch(id,args);
   if(!plain(result))return fixed("UPSTREAM_ERROR");
   if(result.authenticated===false&&result.status===undefined)return fixed("AUTH_REQUIRED");
   if(result.status!=="OK")return fixed(failures.has(result.status)?result.status:"UPSTREAM_ERROR");
   const output=snapshot(result);
   if(!contract.output(output))return fixed("UPSTREAM_ERROR");
   if(!handler.checkResult(args,output.data))return fixed("NOT_OBSERVED");
   return output;
  }catch{return fixed("UPSTREAM_ERROR");}
 }});
}
