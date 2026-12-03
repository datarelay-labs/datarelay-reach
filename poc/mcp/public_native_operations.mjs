// Explicit product promotions. The lab candidate list is never consulted by
// public discovery or dispatch.
const identifier={type:"string",pattern:"^[A-Za-z0-9_-]{1,128}$",maxLength:128};
const validIdentifier=new RegExp(identifier.pattern,"u");
const object=(properties,required=Object.keys(properties))=>({type:"object",properties,required,additionalProperties:false});
const string={type:"string"};
const freeze=value=>{
 if(value&&typeof value==="object"&&!Object.isFrozen(value)){
  for(const child of Object.values(value))freeze(child);
  Object.freeze(value);
 }
 return value;
};
const spec=(operation_id,summary,area,parameters,result)=>({
 operation:{operation_id,summary,area,effect:"read",risk_class:"ordinary_read",
  native_auth_required:true,verification:"synthetic-test-pass",product_version:"7.0.0"},
 parameters,result_schema:object({status:{const:"OK"},data:result})
});

export const publicNativeOperations=freeze([
 spec("system.version","Read the native software version","system",object({}),
  object({software_version:string})),
 spec("receiver.detail","Read a receiver by exact ID in native scope","sensor",object({id:identifier}),
  object({id:identifier,name:string,type:string,connection_status:string},["id","name","type"]))
]);

export function createPublicNativeDispatcher(proof){
 return async(id,parameters)=>{
  if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype)return {status:"INVALID_INPUT"};
  switch(id){
   case "system.version":
    if(Reflect.ownKeys(parameters).length)return {status:"INVALID_INPUT"};
    return proof.inspectSystemCandidate(id);
   case "receiver.detail":
    if(Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"id")||
       typeof parameters.id!=="string"||!validIdentifier.test(parameters.id))return {status:"INVALID_INPUT"};
    return proof.inspectInventoryCandidate(id,parameters);
   default:return {status:"UNVERIFIED_OPERATION"};
  }
 };
}
