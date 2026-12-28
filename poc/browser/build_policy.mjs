import {readFileSync} from "node:fs";

// Which product builds the Native API may be used on is data, not code: `build_approvals.json` ships with a release, and a
// deployment adds or withdraws builds in a file of its own that the Core reads (REACH_OPERATIONS, "Product builds"). An
// entry names a build by the digest of its build hash, the exact addresses it holds for (none: any address), and what it
// allows. The words below are all that can be allowed; what one means is fixed here, so an entry can never open a request
// that no reviewed operation makes. A build without an entry is refused.
const freeze=value=>{for(const inner of Object.values(value))if(inner&&typeof inner==="object")freeze(inner);return Object.freeze(value);};
const capabilities=freeze({
 "alert.read":{scoped_alert_get:{paths:["/api/cases/{caseId}/alerts","/api/getRecord/{index}/{id}"],
  search:"/aella-es/aella-ser-*/_search?ignore_unavailable=true",
  operations:["soc.alert.list","soc.alert.detail","soc.case.inventory","soc.case.evidence"]}},
 "ath.create":{scoped_ath_create:{path:"/api/alert_watchers",method:"POST",operations:["ath.create.plan","ath.create"]}},
 "case.comment":{scoped_case_comment:{path:"/api/cases/{caseId}/comments",method:"POST",
  operations:["soc.analysis.admit","soc.case.comment.plan","soc.case.comment.write"]}}
});
const objectChanges=Object.freeze(["case.tags","alert.status","alert.tag"]);
const words=Object.freeze([...Object.keys(capabilities),...objectChanges]);
const stages=Object.freeze(["approved","candidate","withdrawn"]);
const invalid=()=>Error("Invalid product build approvals");
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;
const exactOrigin=value=>{
 if(typeof value!=="string"||value.length>300)return false;
 try{const url=new URL(value);return url.protocol==="https:"&&url.origin===value;}catch{return false;}
};

/** One entry as the page functions read it. Only a shipped entry may allow everything or hold for any address. */
function compile(entry,shipped){
 if(!plain(entry)||Object.keys(entry).some(key=>!["build_sha256","label","origins","stage","allow","verified"].includes(key))||
    typeof entry.build_sha256!=="string"||!/^[a-f0-9]{64}$/u.test(entry.build_sha256)||
    typeof entry.label!=="string"||!entry.label.trim()||entry.label.length>128||/[\x00-\x1f\x7f]/u.test(entry.label)||
    !stages.includes(entry.stage)||!Array.isArray(entry.origins)||entry.origins.length>16||
    new Set(entry.origins).size!==entry.origins.length||!entry.origins.every(exactOrigin)||!shipped&&!entry.origins.length||
    !Array.isArray(entry.allow)||new Set(entry.allow).size!==entry.allow.length)throw invalid();
 const everything=entry.allow.length===1&&entry.allow[0]==="everything";
 if(everything?!shipped:!entry.allow.every(word=>words.includes(word)))throw invalid();
 // A candidate is there to be tried by reading. It never writes, whatever its entry says.
 if(entry.stage==="candidate"&&entry.allow.some(word=>word!=="alert.read"))throw invalid();
 const {build_sha256,label,origins,stage,allow}=entry;
 const base={build_sha256,label,origins:[...origins],stage};
 if(everything)return freeze({...base,effects:"all"});
 const changes=allow.filter(word=>objectChanges.includes(word));
 return freeze({...base,effects:["read"],...Object.assign({},...allow.filter(word=>Object.hasOwn(capabilities,word)).map(word=>
  structuredClone(capabilities[word]))),...(changes.length?{scoped_object_change:changes}:{})});
}

const holdsFor=(left,right)=>left.build_sha256===right.build_sha256&&
 (!left.origins.length||!right.origins.length||left.origins.some(origin=>right.origins.includes(origin)));

/** The approvals in force: what ships, less what the deployment withdraws, plus what it adds. */
export function buildApprovals(shippedDocument,deployed=[]){
 if(!plain(shippedDocument)||shippedDocument.version!==1||!Array.isArray(shippedDocument.builds)||!Array.isArray(deployed)||
    deployed.length>64)throw invalid();
 const shipped=shippedDocument.builds.map(entry=>compile(entry,true)),added=deployed.map(entry=>compile(entry,false));
 const known=[...shipped,...added.filter(entry=>entry.stage!=="withdrawn")];
 // Two entries for one build at one address would leave open which of them holds.
 if(known.some((entry,index)=>known.slice(index+1).some(other=>holdsFor(entry,other))))throw invalid();
 const withdrawn=added.filter(entry=>entry.stage==="withdrawn");
 const kept=known.flatMap(entry=>{
  const gone=withdrawn.filter(other=>holdsFor(entry,other));
  if(!gone.length)return [entry];
  // One that holds for any address is withdrawn as a whole.
  const origins=entry.origins.filter(origin=>!gone.some(other=>other.origins.includes(origin)));
  return origins.length?[freeze({...entry,origins})]:[];
 });
 return Object.freeze(kept);
}

export const shippedBuilds=freeze(JSON.parse(readFileSync(new URL("./build_approvals.json",import.meta.url),"utf8")));
let current=buildApprovals(shippedBuilds);
/** Worker start only: the Core hands over the entries of the deployment before a page exists. */
export function useDeployedBuilds(deployed){current=buildApprovals(shippedBuilds,deployed);}
/** The approvals that may hold at `origin`. A target that is not a canonical origin gets none that is bound to an address. */
export const approvedBuildsFor=(origin,canonical=true)=>Object.freeze(current.filter(entry=>!entry.origins.length||
 canonical&&entry.origins.includes(origin)));
export const hasCandidate=origin=>approvedBuildsFor(origin).some(entry=>entry.stage==="candidate");
