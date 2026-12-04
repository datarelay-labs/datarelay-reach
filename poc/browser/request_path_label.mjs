// Both MCP denial descriptors and relay logs use the same binding-local label.
// Only explicitly public fixed routes may appear literally; arbitrary segments
// are not evidence that a path contains no identifier or confidential value.
import {createHmac,randomBytes} from "node:crypto";
const publicPaths=new Set(["/","/login","/auth/build_hash","/auth/is_authenticated","/auth/getcurrentuser",
 "/api/software_version","/api/software/version","/api/system_info","/api/user-settings","/api/dashboard/chart-data"]);
export const isRequestPathLabel=value=>publicPaths.has(value)||typeof value==="string"&&/^route:[a-f0-9]{24}$/u.test(value);
export function createRequestPathLabel(){
 const key=randomBytes(32);
 return pathname=>publicPaths.has(pathname)?pathname:"route:"+createHmac("sha256",key).update(pathname).digest("hex").slice(0,24);
}
