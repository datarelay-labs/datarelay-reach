// Both MCP denial descriptors and relay logs use the same binding-local label.
// Only explicitly public fixed routes may appear literally; arbitrary segments
// are not evidence that a path contains no identifier or confidential value.
import {createHmac,randomBytes} from "node:crypto";
import {readFileSync} from "node:fs";
const publicPaths=new Set(["/","/login","/auth/build_hash","/auth/is_authenticated","/auth/getcurrentuser",
 "/api/software_version","/api/software/version","/api/system_info","/api/user-settings","/api/dashboard/chart-data"]);
export const isRequestPathLabel=value=>publicPaths.has(value)||typeof value==="string"&&/^route:[a-f0-9]{24}$/u.test(value);
export function createRequestPathLabel(){
 const key=randomBytes(32);
 return pathname=>publicPaths.has(pathname)?pathname:"route:"+createHmac("sha256",key).update(pathname).digest("hex").slice(0,24);
}

// Fixed DP route words from the public UI bundle. A route shape keeps only these words and masks every other
// segment, so identifiers, tenant names and query values can never appear in a label.
const vocabulary=new Set(JSON.parse(readFileSync(new URL("./dp_ui_api_vocabulary.json",import.meta.url),"utf8")).segments);
export const isRequestRouteShape=value=>typeof value==="string"&&value.length<=96&&
 /^\/api(?:\/(?::x|[a-z][a-z0-9_-]{1,39})){1,6}$/u.test(value)&&value.split("/").slice(2).every(part=>part===":x"||vocabulary.has(part));
export function routeShape(pathname){
 if(typeof pathname!=="string"||!pathname.startsWith("/api/")||pathname.length>512)return null;
 const parts=pathname.slice(5).split("/");
 if(parts.length<1||parts.length>6||parts.some(part=>part===""))return null;
 const shape="/api/"+parts.map(part=>vocabulary.has(part)?part:":x").join("/");
 return isRequestRouteShape(shape)?shape:null;
}
