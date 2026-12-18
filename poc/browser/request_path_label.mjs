import {createHmac,randomBytes} from "node:crypto";

export const isRequestPathLabel=value=>typeof value==="string"&&/^route:[a-f0-9]{24}$/u.test(value);
export function createRequestPathLabel(publicPaths=new Set()){
 const key=randomBytes(32);
 return pathname=>publicPaths.has(pathname)?pathname:"route:"+createHmac("sha256",key).update(pathname).digest("hex").slice(0,24);
}
