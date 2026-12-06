// Universal Browser Core request admission (Rev18). The pinned relay already enforces the destination (one
// origin and TLS pin, redirect, upgrade, size and attachment handling). This profile adds no path, method,
// resource or effect rule: the target application's own authorization decides, and its denials reach the page
// unchanged. Product route lists, reviewed contracts and approvals belong to the optional adapter profile.
export const POLICY_PROFILES = Object.freeze(["reviewed", "universal"]);
export const isPolicyProfile = value => POLICY_PROFILES.includes(value);
const LIVE_MODES = new Set(["HUMAN", "HUMAN_AUTHENTICATED", "HUMAN_VERIFIED", "VERIFYING", "AI", "CLEANUP"]);
export const allowUniversalRequest = ({mode} = {}) => LIVE_MODES.has(mode);

export const universalRefActions=Object.freeze(["wait","open","select","fill","click","check","choose","press","hover","scroll","upload","download"]);
export const upstreamDocumentHeader="x-isoc-upstream-document";
