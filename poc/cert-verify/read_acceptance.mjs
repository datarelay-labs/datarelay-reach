// Trusted lab-only read verification. A dedicated existing native binding
// is supplied by the operator; this does not create or authenticate one.
const plan=Object.freeze([
  ["system.version","inspectSystemCandidate"],
  ["system.info","inspectSystemCandidate"],
  ["tenant.list","inspectTenantCandidate"],
  ...["connector.list","parser.list","ids.custom.exists","case.list",
    "report.config.list","detection.list","sensor.record","user.preferences","event.recent"].map(id=>[id,"inspectInventoryCandidate"]),
  ...["dns_tracking","private_ip_ranges","custom_geo"].map(type=>[
    `data.enrichment.${type}`,"inspectInventoryCandidate","data.enrichment",Object.freeze({type})
  ]),
  ["event.search","inspectInventoryCandidate"],
  ...["system.cluster_health","license.phishing_usage","sensor.profile.defaults","receiver.list",
    "sensor.profile.template.default","query.saved.list","alert.watcher.list","ingestion.port.list",
    "storage.external.list","system.dhcp_lease_period","system.notification.settings",
    "sensor.profile.list","alert.view_filter.list"].map(id=>[id,"inspectInventoryCandidate"])
].map(Object.freeze));
const statuses=new Set(["OK","NOT_OBSERVED","AUTH_REQUIRED","FORBIDDEN","LIMIT_EXCEEDED","UPSTREAM_ERROR","UNVERIFIED_OPERATION"]);
export async function verifyReadCandidates({binding,labConfirmed=false}={}){
  const observations=Object.fromEntries(plan.map(([id])=>[id,"NOT_RUN"]));
  let initial="NOT_RUN",final="NOT_RUN";
  const result=()=>Object.freeze({initial_identity:initial,final_identity:final,
    observations:Object.freeze({...observations}),
    // These are observations, not proof of scope or acceptance.
    role_scope:"NOT_RUN",product_acceptance:"NOT_RUN"});
  if(labConfirmed!==true||typeof binding?.proof?.status!=="function")return result();
  const p=binding.proof;
  // One fixed nonfuture observation window; no operator-supplied query or scope.
  const end=Date.now(),search=Object.freeze({start:end-900000,end,limit:20,offset:0,min_score:70});
  async function identity(){
    try{const r=await p.status();return r?.authenticated===true&&r.current_user_read===true?"OBSERVED":r?.authenticated===false?"AUTH_REQUIRED":"UPSTREAM_ERROR";}
    catch{return "UPSTREAM_ERROR";}
  }
  initial=await identity();if(initial!=="OBSERVED")return result();
  for(const [id,method,operation=id,parameters] of plan){
    if(typeof p[method]!=="function"){observations[id]="UNVERIFIED_OPERATION";continue;}
    try{
      const r=method==="inspectTenantCandidate"?await p[method]():await p[method](operation,id==="event.search"?search:parameters);
      observations[id]=statuses.has(r?.status)?r.status:"UPSTREAM_ERROR";
    }catch{observations[id]="UPSTREAM_ERROR";}
    // Do not keep requesting product data after a lost or uncertain binding.
    if(observations[id]==="AUTH_REQUIRED"){final="AUTH_REQUIRED";return result();}
    const state=await identity();
    if(state!=="OBSERVED"){final=state;return result();}
  }
  final=await identity();return result();
}
