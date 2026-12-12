import {openBrowserGateway} from "./browser_gateway.mjs";
import {createReadMcpServer} from "./native_read_batch.mjs";

export const openRemoteGateway=options=>openBrowserGateway({...options,createProductMcpServer:createReadMcpServer});
