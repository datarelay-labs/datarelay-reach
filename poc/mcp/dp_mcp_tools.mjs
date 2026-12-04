import {validDownloadSpec,validDownloadBytes} from "../browser/download_format.mjs";
import {browserTools as reviewedBrowserTools} from "./dp_browser_tools.mjs";
import {createReadGateway} from "./read_gateway.mjs";

import {publicNativeOperations} from "./public_native_operations.mjs";
import {executableIds as ids,executableCatalog,searchOperations,searchSchema} from "./catalog_registry.mjs";
import {empty} from "./browser_mcp_server.mjs";
const tools=[
 {name:"auth_status",description:"Read native authentication state",inputSchema:empty},
 {name:"search_operations",description:"Search and paginate verified read-only PoC operations",inputSchema:searchSchema},
 {name:"describe_operation",description:"Describe a fixed PoC operation",inputSchema:{type:"object",properties:{operation_id:{type:"string",enum:ids}},required:["operation_id"],additionalProperties:false}},
 {name:"execute_operation",description:"Run a fixed read-only PoC operation",inputSchema:{
   type:"object",properties:{operation_id:{type:"string",enum:ids},parameters:empty},
   required:["operation_id","parameters"],additionalProperties:false}}
];

export const dpMcpTools={tools,reviewedBrowserTools,createReadGateway,publicNativeOperations,ids,executableCatalog,searchOperations,searchSchema,validDownloadSpec,validDownloadBytes};
