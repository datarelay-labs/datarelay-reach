import {isDeepStrictEqual} from "node:util";

// Empty origins preserves the original origin-independent AIO approval only.
const reviewed=[
    {"build_sha256":"13005981173e2ed93fcca24a82df67ffb6670fb27a5e908dcd9dcfc912f2ed72","label":"AIO 1d34e22e","origins":[],"effects":"all"},
    {"build_sha256":"0bd0de6307f4144c20579350d78f8d0b3bf2f3da13858aefca7cf8a21bd7bdfc","label":"PoC APAC 72c8920","origins":["https://poc-apac.stellarcyber.cloud"],"effects":["read"],"scoped_alert_get":{"paths":["/api/cases/{caseId}/alerts","/api/getRecord/{index}/{id}"],"operations":["soc.alert.detail","soc.case.inventory","soc.case.evidence"]},"scoped_ath_create":{"path":"/api/alert_watchers","method":"POST","operations":["ath.create.plan","ath.create"]},"scoped_case_comment":{"path":"/api/cases/{caseId}/comments","method":"POST","operations":["soc.analysis.admit","soc.case.comment.plan","soc.case.comment.write"]},"scoped_object_change":["case.tags","alert.status","alert.tag"]}
];
const alertGet=reviewed[1].scoped_alert_get;
Object.freeze(alertGet.paths);
Object.freeze(alertGet.operations);
Object.freeze(alertGet);
Object.freeze(reviewed[1].scoped_ath_create.operations);
Object.freeze(reviewed[1].scoped_ath_create);
Object.freeze(reviewed[1].scoped_case_comment.operations);
Object.freeze(reviewed[1].scoped_case_comment);
Object.freeze(reviewed[1].scoped_object_change);
export function validateBuilds(raw){
 if(raw.build_sha256!==reviewed[0].build_sha256||!isDeepStrictEqual(raw.approved_builds,reviewed))
  throw Error("Invalid read catalog build approvals");
 return Object.freeze(reviewed.map(entry=>Object.freeze({...entry,
  origins:Object.freeze(entry.origins),effects:Object.freeze(entry.effects)})));
}
