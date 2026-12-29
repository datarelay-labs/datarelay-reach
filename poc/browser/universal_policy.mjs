// Universal Browser Core request admission (Rev18). The pinned relay already enforces the destination (one
// origin and TLS pin, redirect, upgrade, size and attachment handling). This profile adds no path, method,
// resource or effect rule: the target application's own authorization decides, and its denials reach the page
// unchanged. Product route lists, reviewed contracts and approvals belong to the optional adapter profile.
const LIVE_MODES = new Set(["HUMAN", "HUMAN_AUTHENTICATED", "HUMAN_VERIFIED", "VERIFYING", "AI", "CLEANUP"]);
export const allowUniversalRequest = ({mode} = {}) => LIVE_MODES.has(mode);

export const universalRefActions=Object.freeze(["wait","open","select","fill","type","click","dblclick","contextclick","drag","slide","check","choose","press","hover","scroll","upload","download"]);
// Kinds a batch step can bind by role and name: drag needs a second reference, upload staged files, slide a slider role.
export const universalBoundKinds=Object.freeze(universalRefActions.filter(kind=>!["drag","upload","slide"].includes(kind)));
export const universalPointActions=Object.freeze(["click","hover","dblclick","contextclick","drag"]);
export const refPressKeys=Object.freeze(["Enter","Escape","Tab","ArrowDown","ArrowUp","ArrowLeft","ArrowRight",
  "Space","Backspace","Delete","Home","End","PageDown","PageUp"]);
export const refPressModifiers=Object.freeze(["Control","Shift","Alt","Meta"]);
export const refTypeMaxLength=1000;
// A whole text is put into a field in one step, so its length costs no time; a query, a rule or a paragraph fits.
export const refFillMaxLength=10000;
export const upstreamDocumentHeader="x-isoc-upstream-document";
