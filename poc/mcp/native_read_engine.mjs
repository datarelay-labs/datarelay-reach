import Ajv from "ajv";
import {STATUS_CONTRACTS} from "./error_contract.mjs";
import {nativeOperationRegistry} from "./public_native_operations.mjs";
import {compileNativeContracts,createNativeReadExecutor} from "../native-api/read_executor.mjs";
import {athReadRegistry,athReadHandlers} from "../native-api/ath_reads.mjs";
import {queryReadHandlers} from "../native-api/query_reads.mjs";

// Shared composition for the reviewed Native API query slice. The dispatcher
// supplies its existing bound proof. No public MCP schema or session policy changes.
const compiled=new Map();
function contracts(registry){
 if(compiled.has(registry.revision))return compiled.get(registry.revision);
 const ajv=new Ajv({strictSchema:true,strictTypes:false,strictRequired:false,allowUnionTypes:true,
  ownProperties:true,coerceTypes:false,useDefaults:false,removeAdditional:false});
 const value=compileNativeContracts(registry,schema=>ajv.compile(schema));
 compiled.set(registry.revision,value);
 return value;
}
export function createQueryReadEngine(dispatch){
 return createNativeReadExecutor({registry:nativeOperationRegistry,contracts:contracts(nativeOperationRegistry),handlers:queryReadHandlers,dispatch,
  isKnownFailure:status=>Object.hasOwn(STATUS_CONTRACTS,status)});
}

// Uses the same schema compiler and read executor as the public query slice.
// Candidate registry is private and revision-pinned; no catalog promotion.
export function createAthReadEngine(dispatch){
 return createNativeReadExecutor({registry:athReadRegistry,contracts:contracts(athReadRegistry),handlers:athReadHandlers,
  dispatch:(id,args)=>dispatch(id,Object.keys(args).length?args:null),
  isKnownFailure:status=>Object.hasOwn(STATUS_CONTRACTS,status)});
}
