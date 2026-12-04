import {openBrowserHttp} from "./browser_http.mjs";
import {createReadMcpServer} from "./native_read_batch.mjs";

export const openPrivateHttp=options=>openBrowserHttp({...options,createProductMcpServer:createReadMcpServer});
