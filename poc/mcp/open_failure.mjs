// Why a sign-in browser could not be opened, as one fixed word. Error text is never returned or logged: it can carry
// addresses, paths and page content. Anything not recognised is "other".
export const OPEN_FAILURE_STAGES=Object.freeze(["validate","prepare","begin","binding","restoration"]);
export const OPEN_FAILURE_CAUSES=Object.freeze(["address_unresolved","address_refused","tls_unreachable","tls_untrusted",
  "allocator_config","browser_launch","navigation_certificate","navigation_dns","navigation_network","navigation_timeout","restore_failed","other"]);

const CODES=new Map([
  ["DP_ADDRESS_UNRESOLVED","address_unresolved"],["DP_ADDRESS_FORBIDDEN","address_refused"],["DP_ADDRESS_INVALID","address_refused"],
  ["DP_TLS_UNREACHABLE","tls_unreachable"],["DP_TLS_UNTRUSTED","tls_untrusted"],["SESSION_STATE_APPLY_FAILED","restore_failed"]]);
const PATTERNS=Object.freeze([
  [/allocator configuration/iu,"allocator_config"],
  [/Executable doesn't exist|browserType\.launch/iu,"browser_launch"],
  [/net::ERR_(?:CERT|SSL|BAD_SSL)/u,"navigation_certificate"],
  [/net::ERR_NAME_NOT_RESOLVED/u,"navigation_dns"],
  [/net::ERR_/u,"navigation_network"],
  // The site did not answer the first navigation in time (no response at all, not a refusal).
  [/^page\.goto: Timeout \d+ms exceeded/u,"navigation_timeout"]]);

export function openFailureCause(error){
  const byCode=typeof error?.code==="string"?CODES.get(error.code):undefined;
  if(byCode)return byCode;
  const text=typeof error?.message==="string"?error.message.slice(0,2000):"";
  for(const [pattern,cause] of PATTERNS)if(pattern.test(text))return cause;
  return "other";
}

// C30: what the person is told for each cause, in plain words. Fixed text only, so nothing from the error reaches the page.
const MESSAGES=Object.freeze({
  address_unresolved:"The site's address could not be found. Check that the address is spelled correctly.",
  address_refused:"This address is not allowed for a registered site.",
  tls_unreachable:"The server could not reach the site. It may be down or blocked from here; try again shortly.",
  tls_untrusted:"The site's certificate is not trusted. Check the HTTPS origin and certificate.",
  allocator_config:"The browser service is not set up correctly. This is a Reach problem, not the site's; please report it.",
  browser_launch:"The browser could not be started. This is a Reach problem, not the site's; please report it.",
  navigation_certificate:"The site's certificate was refused when the page loaded. Check the HTTPS origin and certificate.",
  navigation_dns:"The site's address could not be found when the page loaded. Try again shortly.",
  navigation_network:"The connection to the site failed while the page loaded. Try again shortly.",
  navigation_timeout:"The site did not answer in time. It may be slow or briefly down. Your saved sign-in is kept; try again shortly.",
  restore_failed:"Your saved sign-in could not be applied. Sign in to the site again.",
  other:"The site could not be opened. The failure was recorded for the operator; try again shortly."});
// Passing conditions: the same link may work a little later.
export const TRANSIENT_OPEN_FAILURES=Object.freeze(["tls_unreachable","navigation_dns","navigation_network","navigation_timeout","other"]);
export function openFailureMessage(cause){return MESSAGES[OPEN_FAILURE_CAUSES.includes(cause)?cause:"other"];}
// Failures a saved sign-in cannot cause: the browser never got an answer from the site, or never started.
export const STATE_INDEPENDENT_FAILURES=Object.freeze(["navigation_timeout","navigation_dns","tls_unreachable","browser_launch","allocator_config"]);
