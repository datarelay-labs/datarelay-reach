// Trusted configuration: exact HTTPS callbacks, plus explicitly configured
// HTTP loopback host/path templates. Only the loopback port may vary.
const loopbackHosts=new Set(["127.0.0.1","[::1]","localhost"]);
function parsed(value){
 if(typeof value!=="string"||value.length>2048||/[?#]/u.test(value))return null;
 try{
  const u=new URL(value);
  if(u.href!==value||u.username||u.password||u.search||u.hash||u.port==="0")return null;
  return u;
 }catch{return null;}
}
function loopback(u){return u?.protocol==="http:"&&loopbackHosts.has(u.hostname);}
function loopbackKey(u){return u.protocol+"//"+u.hostname+u.pathname;}
export function createRedirectPolicy(values){
 if(!Array.isArray(values)||!values.length||values.length>16)throw Error("Trusted redirect configuration required");
 const exact=new Set(),local=new Set();
 for(const value of values){
  const u=parsed(value);
  if(u?.protocol==="https:")exact.add(value);
  else if(loopback(u)&&!u.port)local.add(loopbackKey(u));
  else throw Error("Exact HTTPS or port-free HTTP loopback template required");
 }
 function callbackAllowed(value){
  const u=parsed(value);if(!u)return false;
  if(exact.has(value))return true;
  if(loopback(u))return local.has(loopbackKey(u));
  return exact.has("https://chatgpt.com/connector_platform_oauth_redirect")&&
    /^https:\/\/chatgpt\.com\/connector\/oauth\/[A-Za-z0-9_-]{1,200}$/.test(value);
 }
 function registeredCallbackAllowed(registered,requested){
  if(!callbackAllowed(requested)||!Array.isArray(registered))return false;
  const u=parsed(requested);
  return registered.some(value=>{
   if(!callbackAllowed(value))return false;
   if(value===requested)return true;
   const r=parsed(value);
   return loopback(r)&&loopback(u)&&loopbackKey(r)===loopbackKey(u);
  });
 }
 return Object.freeze({callbackAllowed,registeredCallbackAllowed});
}
