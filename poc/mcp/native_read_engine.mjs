import Ajv from "ajv";
import {STATUS_CONTRACTS} from "./error_contract.mjs";
import {nativeOperationRegistry} from "./public_native_operations.mjs";
import {compileNativeContracts,createNativeReadExecutor} from "../native-api/read_executor.mjs";
import {queryReadHandlers} from "../native-api/query_reads.mjs";

// Shared composition for the reviewed Native API query slice. The dispatcher
// supplies its existing bound proof. No public MCP schema or session policy changes.
let compiled;
function contracts(){
 if(compiled)return compiled;
 const ajv=new Ajv({strictSchema:true,strictTypes:false,strictRequired:false,allowUnionTypes:true,
  ownProperties:true,coerceTypes:false,useDefaults:false,removeAdditional:false});
 compiled=compileNativeContracts(nativeOperationRegistry,schema=>ajv.compile(schema));
 return compiled;
}
export function createQueryReadEngine(dispatch){
 return createNativeReadExecutor({registry:nativeOperationRegistry,contracts:contracts(),handlers:queryReadHandlers,dispatch,
  isKnownFailure:status=>Object.hasOwn(STATUS_CONTRACTS,status)});
}
