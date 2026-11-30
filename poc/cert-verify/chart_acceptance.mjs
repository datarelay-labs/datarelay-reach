// Trusted lab acceptance only. No public tool or login surface. Do not
// run until the operator has designated an unused disposable test chart.
import {exerciseChartActions} from "../browser/native_chart_proof.mjs";
import {summarizeRoles} from "../browser/tenant_role_proof.mjs";
export async function verifyChartAcceptance({admin,reader,labObjectConfirmed=false}={}){
 const notRun=()=>({target:"NOT_RUN",baseline:"NOT_RUN",validate_only:"NOT_RUN",admin_change:"NOT_RUN",reader_denial:"NOT_RUN",unchanged_after_denial:"NOT_RUN",restore:"NOT_RUN"});
 if(labObjectConfirmed!==true||!admin||!reader||admin===reader||admin.proof===reader.proof||typeof admin.proof?.inspectRoleCandidate!=="function"||![admin,reader].every(b=>typeof b.proof?.inspectChartCandidate==="function"))return notRun();
 let reference;try{reference=await admin.proof.inspectRoleCandidate(null);}catch{return notRun();}
 const refs=reference?.targets;
 if(reference?.status!=="OK"||!summarizeRoles({admin:reference.report}).admin_reference||!Array.isArray(refs)||refs.length!==2||refs[0]===refs[1]||!refs.every(v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v)))return notRun();
 const custId=refs[0];
 return exerciseChartActions((role,action,target,baseline)=>(role==="admin"?admin:reader).proof.inspectChartCandidate(action,custId,target,baseline));
}
