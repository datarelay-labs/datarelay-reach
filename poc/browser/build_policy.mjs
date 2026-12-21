import {isDeepStrictEqual} from "node:util";

// Empty origins preserves the original origin-independent AIO approval only.
const reviewed=[
    {"build_sha256":"13005981173e2ed93fcca24a82df67ffb6670fb27a5e908dcd9dcfc912f2ed72","label":"AIO 1d34e22e","origins":[],"effects":"all"},
    {"build_sha256":"0bd0de6307f4144c20579350d78f8d0b3bf2f3da13858aefca7cf8a21bd7bdfc","label":"PoC APAC 72c8920","origins":["https://poc-apac.stellarcyber.cloud"],"effects":["read"],"scoped_alert_post":{"path":"/api/asset_events","operations":["soc.alert.detail","soc.case.inventory","soc.case.evidence"]}}
];
const alertPost=reviewed[1].scoped_alert_post;
Object.freeze(alertPost.operations);
Object.freeze(alertPost);
export function validateBuilds(raw){
 if(raw.build_sha256!==reviewed[0].build_sha256||!isDeepStrictEqual(raw.approved_builds,reviewed))
  throw Error("Invalid read catalog build approvals");
 return Object.freeze(reviewed.map(entry=>Object.freeze({...entry,
  origins:Object.freeze(entry.origins),effects:Object.freeze(entry.effects)})));
}
