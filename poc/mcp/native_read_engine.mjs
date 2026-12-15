import Ajv from "ajv";
import {nativeOperationRegistry} from "./public_native_operations.mjs";
import {compileNativeContracts,createNativeReadExecutor} from "../native-api/read_executor.mjs";
import {queryReadHandlers} from "../native-api/query_reads.mjs";

// This composition is exercised by component tests. The actual worker
// integration is N2; no legacy Gateway or public MCP schema is changed here.
export function createQueryReadEngine(dispatch){
 const ajv=new Ajv({strictSchema:true,strictTypes:false,strictRequired:false,allowUnionTypes:true,
  ownProperties:true,coerceTypes:false,useDefaults:false,removeAdditional:false});
 const contracts=compileNativeContracts(nativeOperationRegistry,schema=>ajv.compile(schema));
 return createNativeReadExecutor({registry:nativeOperationRegistry,contracts,handlers:queryReadHandlers,dispatch});
}
