// Why a sign-in browser could not be opened, as one fixed word. Error text is never returned or logged: it can carry
// addresses, paths and page content. Anything not recognised is "other".
export const OPEN_FAILURE_STAGES=Object.freeze(["validate","prepare","begin","binding","restoration"]);
export const OPEN_FAILURE_CAUSES=Object.freeze(["address_unresolved","address_refused","tls_unreachable","tls_untrusted",
  "allocator_config","browser_launch","navigation_certificate","navigation_dns","navigation_network","restore_failed","other"]);

const CODES=new Map([
  ["DP_ADDRESS_UNRESOLVED","address_unresolved"],["DP_ADDRESS_FORBIDDEN","address_refused"],["DP_ADDRESS_INVALID","address_refused"],
  ["DP_TLS_UNREACHABLE","tls_unreachable"],["DP_TLS_UNTRUSTED","tls_untrusted"],["SESSION_STATE_APPLY_FAILED","restore_failed"]]);
const PATTERNS=Object.freeze([
  [/allocator configuration/iu,"allocator_config"],
  [/Executable doesn't exist|browserType\.launch/iu,"browser_launch"],
  [/net::ERR_(?:CERT|SSL|BAD_SSL)/u,"navigation_certificate"],
  [/net::ERR_NAME_NOT_RESOLVED/u,"navigation_dns"],
  [/net::ERR_/u,"navigation_network"]]);

export function openFailureCause(error){
  const byCode=typeof error?.code==="string"?CODES.get(error.code):undefined;
  if(byCode)return byCode;
  const text=typeof error?.message==="string"?error.message.slice(0,2000):"";
  for(const [pattern,cause] of PATTERNS)if(pattern.test(text))return cause;
  return "other";
}
