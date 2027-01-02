// Redirect (callback) policy shared by DCR, CIMD and the authorize endpoint.
//
// Standards-based and client-agnostic, mirroring the established ISOC
// Authenticated Web MCP policy (crates/isoc-oauth default-callback-policy):
//  - bundled data for well-known remote MCP clients (exact HTTPS callbacks and
//    one id-suffixed HTTPS prefix), so no per-deployment client list is needed;
//  - RFC 8252 native loopback callbacks (HTTP, localhost/127.0.0.1/[::1], a
//    simple absolute path, optional ephemeral port) for CLI clients such as
//    Claude Code and Codex, with only the port allowed to vary after
//    registration;
//  - deployment configuration is purely additive (exact HTTPS callbacks) and
//    can never remove or weaken the bundled rules.
export const DEFAULT_REDIRECT_POLICY=Object.freeze({
 exact_https:Object.freeze([
  "https://chatgpt.com/connector_platform_oauth_redirect",
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
  "https://www.cursor.com/agents/mcp/oauth/callback"]),
 https_path_id_prefixes:Object.freeze(["https://chatgpt.com/connector/oauth/"])
});
const loopbackHosts=new Set(["127.0.0.1","[::1]","localhost"]);
const simpleLoopbackPath=/^\/(?:[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*\/?)?$/u;
const idSuffix=/^[A-Za-z0-9_-]{1,200}$/u;
function parsed(value){
 if(typeof value!=="string"||value.length>2048||/[?#]/u.test(value))return null;
 try{
  const u=new URL(value);
  if(u.href!==value||u.username||u.password||u.search||u.hash||u.port==="0")return null;
  return u;
 }catch{return null;}
}
function loopback(u){return u?.protocol==="http:"&&loopbackHosts.has(u.hostname)&&u.pathname.length<=128&&simpleLoopbackPath.test(u.pathname);}
function loopbackKey(u){return u.protocol+"//"+u.hostname+u.pathname;}
export function createRedirectPolicy(values=[],defaults=DEFAULT_REDIRECT_POLICY){
 if(!Array.isArray(values)||values.length>16)throw Error("Trusted redirect configuration must be an array of at most 16 entries");
 const exact=new Set(defaults.exact_https),prefixes=[...defaults.https_path_id_prefixes];
 for(const value of values){
  const u=parsed(value);
  if(u?.protocol==="https:")exact.add(value);
  else if(!loopback(u)||u.port)throw Error("Exact HTTPS or port-free HTTP loopback template required");
  // Loopback entries are accepted for older configurations; they are already
  // covered by the generic RFC 8252 rule.
 }
 const origins=new Set([...exact,...prefixes].map(value=>new URL(value).origin));
 function callbackAllowed(value){
  const u=parsed(value);if(!u)return false;
  if(exact.has(value))return true;
  if(loopback(u))return true;
  return u.protocol==="https:"&&prefixes.some(prefix=>value.startsWith(prefix)&&idSuffix.test(value.slice(prefix.length)));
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
 return Object.freeze({callbackAllowed,registeredCallbackAllowed,httpsOrigins:Object.freeze([...origins])});
}
