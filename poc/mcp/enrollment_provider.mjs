// Development-only restricted enrollment provider for the pinned MCP SDK.
// Operator approval is an injected trusted boundary, NOT a public consent form.
// No DP passwords, cookies, OTPs or product login state are processed here.
import {randomBytes,randomUUID,createHash} from "node:crypto";
import {createRedirectPolicy} from "./redirect_policy.mjs";
import {createClientMetadataResolver} from "./client_metadata.mjs";
import {AccessDeniedError,InvalidClientMetadataError,InvalidGrantError,InvalidScopeError,InvalidRequestError,InvalidTokenError,TemporarilyUnavailableError} from "@modelcontextprotocol/sdk/server/auth/errors.js";
const digest=s=>createHash("sha256").update(s).digest("hex");
const secret=()=>randomBytes(32).toString("base64url");
const opaque=s=>typeof s==="string"&&/^[A-Za-z0-9_-]{43}$/.test(s);
const ISSUED=Symbol("issued"),SCOPE="mcp:tools",CLIENT_IDLE_SECONDS=3600,MAX_CLIENTS=32;
function resourceUrl(s){
 const u=new URL(s);
 if(u.protocol!=="https:"||u.username||u.password||u.pathname!=="/mcp"||u.search||u.hash||u.href!==s)throw Error("Exact HTTPS MCP resource required");
 return u.href;
}
const MAX_SPENT_PER_GRANT=4096,MAX_STORED_SPENT_PER_GRANT=64;
export function createEnrollmentProvider({resource,allowedRedirects=[],clientMetadata={},onDiagnostic=null,approve,onRevoke=async()=>{},onAbandon=async()=>{},validateGrant=async()=>true,clock=()=>Date.now(),allowReplacement=false,maxGrants=4,refreshRetryMs=60000,accessGraceSeconds=30,grantTtlSeconds=86400,maxGrantLifetimeSeconds=172800,approvalTimeoutMs=60000,validationTimeoutMs=15000,store=null,persistGrant=()=>true,grantExtra=null,saveTimeoutMs=10000}={}){
 const target=resourceUrl(resource);
 if(store!==null&&(typeof store?.save!=="function"||typeof store.load!=="function"||typeof store.clear!=="function")||typeof persistGrant!=="function"||(grantExtra!==null&&typeof grantExtra!=="function")||typeof allowReplacement!=="boolean"||typeof approve!=="function"||typeof onRevoke!=="function"||typeof onAbandon!=="function"||typeof validateGrant!=="function"||!Number.isSafeInteger(maxGrants)||maxGrants<1||maxGrants>20||
 !Number.isSafeInteger(approvalTimeoutMs)||approvalTimeoutMs<1||approvalTimeoutMs>300000||!Number.isSafeInteger(validationTimeoutMs)||validationTimeoutMs<1||validationTimeoutMs>120000||
 !Number.isSafeInteger(refreshRetryMs)||refreshRetryMs<0||refreshRetryMs>300000||!Number.isSafeInteger(accessGraceSeconds)||accessGraceSeconds<0||accessGraceSeconds>120||
 !Number.isSafeInteger(grantTtlSeconds)||grantTtlSeconds<60||grantTtlSeconds>86400||!Number.isSafeInteger(maxGrantLifetimeSeconds)||maxGrantLifetimeSeconds<grantTtlSeconds||maxGrantLifetimeSeconds>172800||
 !Array.isArray(allowedRedirects)||allowedRedirects.length>16)throw Error("Trusted enrollment configuration required");
 const {callbackAllowed,registeredCallbackAllowed,httpsOrigins}=createRedirectPolicy(allowedRedirects);
 // CIMD (HTTPS client_id metadata documents) is on by default; pass clientMetadata:false to disable.
 const cimd=clientMetadata===false?null:createClientMetadataResolver({callbackAllowed,onDiagnostic,...clientMetadata});
 const clients=new Map(),codes=new Map(),access=new Map(),refresh=new Map(),spent=new Map(),grants=new Map();
 // Why a grant ended, kept by refresh-token digest for a day (at most ENDED_MAX entries) so a later refused refresh can say
 // "expired", "replayed" or "revoked" instead of only "unknown". No token, client or owner identifier leaves this module.
 const ended=new Map(),ENDED_MAX=256,ENDED_SECONDS=86400,ENDED_REASONS=new Set(["terminal","expired","replay","refresh_failed","client_revoke","closed","replaced"]);
 const refused=(reason,c)=>{if(typeof onDiagnostic!=="function")return;
   try{Promise.resolve(onDiagnostic({kind:"oauth_refresh",reason,client_kind:typeof c?.client_id==="string"&&c.client_id.startsWith("https://")?"metadata_document":"registered"})).catch(()=>{});}catch{}};
 const refuse=(reason,c)=>{refused(reason,c);return new InvalidGrantError("Invalid refresh token");};
 let closed=false,pending=0,exchanging=0;
 // Optional at-rest copy of the grants (digests and metadata only) so a normal restart keeps them. The copy follows every
 // change that matters before the caller is answered, and a revoke removes it. Shutting down is not a revoke: it leaves it.
 const stateNote=(outcome,count)=>{if(typeof onDiagnostic!=="function")return;
   try{Promise.resolve(onDiagnostic({kind:"oauth_state",outcome,grants:count})).catch(()=>{});}catch{}};
 const keepable=g=>{try{return persistGrant(g.id)===true&&extraOf(g)!==false;}catch{return false;}};
 // A small note from the owner of the provider that travels with a stored grant (for example who it belongs to). A note that
 // cannot be produced or is not a short string makes the grant not storable: a grant is never kept with a note it should have had.
 const extraOf=g=>{if(grantExtra===null)return undefined;const note=grantExtra(g.id);return typeof note==="string"&&note.length>=1&&note.length<=512?note:false;};
 let saving=Promise.resolve();
 // A disk that does not answer must not hold up a refresh, a revoke or shutdown for ever.
 const within=work=>{let timer;return Promise.race([Promise.resolve(work),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("store timeout")),saveTimeoutMs);})]).finally(()=>clearTimeout(timer));};
 // Only the newest spent tokens of each grant are stored: the file stays small and every write stays quick. A token older than
 // that is still refused after a restart (it is unknown), it just no longer ends the grant as a replay would.
 const keepNewest=entries=>{const seen=new Map();for(let i=entries.length-1;i>=0;i--){const owner=entries[i][1].owner,n=(seen.get(owner)??0)+1;seen.set(owner,n);if(n>MAX_STORED_SPENT_PER_GRANT)entries.splice(i,1);}return entries;};
 function snapshot(){
   const t=now(),kept=[...grants.values()].filter(g=>g.invalidated!==true&&g.expires>t&&keepable(g)),ids=new Set(kept.map(g=>g.id)),owners=new Set(kept.map(g=>g.client));
   return {
     clients:[...clients].filter(([id])=>owners.has(id)).map(([,e])=>({metadata:{client_id:e.metadata.client_id,client_id_issued_at:e.metadata.client_id_issued_at,redirect_uris:[...e.metadata.redirect_uris]},lastUsed:e.lastUsed})),
     grants:kept.map(g=>{const extra=extraOf(g);return {id:g.id,client:g.client,expires:g.expires,hard:g.hard,...(extra===undefined?{}:{extra})};}),
     // A refresh that is still waiting for its proof has consumed its token but has no successor yet: until the successor
     // exists, that token is the grant's live one, so a restart in that moment loses nothing (and replays nothing).
     refresh:[...refresh,...[...spent].filter(([,v])=>v.flight&&!v.result)].filter(([,v])=>ids.has(v.owner)).map(([k,v])=>({digest:k,owner:v.owner,client:v.client,expires:v.expires})),
     spent:keepNewest([...spent].filter(([,v])=>ids.has(v.owner)&&!(v.flight&&!v.result))).map(([k,v])=>({digest:k,owner:v.owner,client:v.client,at:v.at}))
   };
 }
 // The state is captured now and written in order. A failed write must not leave an older state that could bring back a
 // token that has since been rotated away or revoked, so the stored copy is removed instead; the grant keeps working in memory.
 function persist(){
   if(store===null||closed)return Promise.resolve();
   let captured;try{captured=snapshot();}catch{return Promise.resolve();}
   // The chain waits for each write to really finish, so a slow one can never land after a newer one. Only the caller
   // stops waiting after the timeout; later writes queue behind the slow one.
   const mine=saving=saving.then(async()=>{
     try{await store.save(captured);}
     catch{stateNote("SAVE_FAILED",captured.grants.length);try{await store.clear();}catch{stateNote("CLEAR_FAILED",0);}}
   });
   return within(mine).catch(()=>stateNote("SAVE_FAILED",captured.grants.length));
 }
 let restoredOnce=false;
 async function restore(){
   if(store===null)return {grants:0,list:[]};
   if(restoredOnce||closed)return {grants:grants.size,list:[]};
   restoredOnce=true;
   let loaded;
   try{loaded=await store.load();}catch{stateNote("LOAD_FAILED",0);return {grants:0,list:[]};}
   const s=loaded?.snapshot;
   if(!s){stateNote(loaded?.reason==="REJECTED"?"REJECTED":"ABSENT",0);return {grants:0,list:[]};}
   const t=now();
   for(const c of s.clients){
     if(clients.size>=MAX_CLIENTS||!c.metadata.redirect_uris.every(callbackAllowed))continue;
     const metadata=Object.freeze({client_id:c.metadata.client_id,client_id_issued_at:c.metadata.client_id_issued_at,redirect_uris:Object.freeze([...c.metadata.redirect_uris]),
       token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"]});
     clients.set(metadata.client_id,{metadata,lastUsed:t});
   }
   const live=new Set(s.refresh.filter(r=>r.expires>t).map(r=>r.owner));
   const list=[];
   for(const g of s.grants){
     if(grants.size>=maxGrants||g.expires<=t||g.hard<=t||!live.has(g.id)||!(clients.has(g.client)||(cimd!==null&&g.client.startsWith("https://"))))continue;
     // The current policy is a ceiling for what was stored: a tightened limit applies to old grants too.
     const hard=Math.min(g.hard,t+maxGrantLifetimeSeconds);
     grants.set(g.id,{id:g.id,client:g.client,expires:Math.min(g.expires,hard,t+grantTtlSeconds),hard});
     list.push(g.extra===undefined?{id:g.id}:{id:g.id,extra:g.extra});
   }
   for(const r of s.refresh)if(r.expires>t&&grants.get(r.owner)?.client===r.client)refresh.set(r.digest,{owner:r.owner,client:r.client,expires:r.expires});
   for(const r of s.spent){
     const g=grants.get(r.owner);
     if(!g||g.client!==r.client)continue;
     (g.spentKeys??=[]).push(r.digest);
     spent.set(r.digest,{owner:r.owner,client:r.client,expires:0,at:r.at,result:null,flight:null,restored:true});
     if(g.spentKeys.length>MAX_SPENT_PER_GRANT)spent.delete(g.spentKeys.shift());
   }
   stateNote("RESTORED",grants.size);
   return {grants:grants.size,list};
 }
 const pendingControllers=new Map(),pendingClients=new Map(),exchangeFlights=new Map(),refreshFlights=new Map();
 let grantUsage=0;
 const now=()=>Math.floor(clock()/1000);
 // Reclaim idle dynamic registrations without evicting a client that
 // still owns a pending authorization, code, exchange or grant.
 function reapClients(){
   const t=now(),active=new Set(pendingClients.values());
   for(const v of codes.values())active.add(v.client);
   for(const v of exchangeFlights.values())active.add(v.client);
   for(const v of grants.values())active.add(v.client);
   for(const [id,entry] of clients){
     if(active.has(id)){entry.lastUsed=t;continue;}
     if(entry.lastUsed+CLIENT_IDLE_SECONDS<=t)clients.delete(id);
   }
 }
 function sameResource(r){return r===undefined||r.href===target;}
 function scope(s){if(s!==undefined&&s.length&&!(s.length===1&&s[0]===SCOPE))throw new InvalidScopeError("Unsupported scope");}
 // `reason` tells the trusted runtime why the grant ended. Only a security event ("replay", or the default
 // terminal revocation) is final for the product session behind it; see the gateway for the policy.
 async function revoke(id,reason="terminal"){
   const controller=pendingControllers.get(id);controller?.abort();refreshFlights.get(id)?.abort();
   const flight=exchangeFlights.get(id);if(flight){flight.controller.abort();await flight.abandon();return;}
   const g=grants.get(id);
   if(!g){
     let found=false;
     for(const [k,v] of codes)if(v.owner===id){codes.delete(k);found=true;}
     if(found||controller)await onAbandon(id);
     return;
   }
   const endedAs="ended_"+(ENDED_REASONS.has(reason)?reason:"other"),endedAt=clock();
   for(const m of [spent,refresh])for(const [k,v] of m)if(v.owner===id){ended.delete(k);ended.set(k,{reason:endedAs,at:endedAt});}
   while(ended.size>ENDED_MAX)ended.delete(ended.keys().next().value);
   grants.delete(id);
   for(const m of [access,refresh,spent,codes])for(const [k,v] of m)if(v.owner===id)m.delete(k);
   // Native teardown does not wait for the disk.
   const saved=persist();
   try{await onRevoke(id,reason);}finally{await saved;}
 }
 async function reap(){
   const t=now();
   for(const [k,v] of codes)if(v.expires<=t){codes.delete(k);await onAbandon(v.owner);}
   for(const [k,v] of access)if(v.expires<=t)access.delete(k);
   for(const [k,v] of ended){if(clock()-v.at>ENDED_SECONDS*1000)ended.delete(k);else break;}
   for(const rec of spent.values())if(rec.result&&clock()-rec.at>refreshRetryMs)rec.result=null;
   for(const [id,g] of grants)if(g.expires<=t)await revoke(id,"expired");
   reapClients();
 }
 function getCode(c,k){
   if(closed||!opaque(k))throw new InvalidGrantError("Invalid authorization code");
   const v=codes.get(digest(k));
   if(!v||v.client!==c.client_id||v.expires<=now())throw new InvalidGrantError("Invalid authorization code");
   return v;
 }
 function issue(g){
   // The grant slides with every successful issue, bounded by its absolute lifetime.
   g.lastUsed=++grantUsage;
   g.expires=Math.min(g.hard,now()+grantTtlSeconds);
   const a=secret(),r=secret(),expires=Math.min(now()+600,g.expires);
   access.set(digest(a),{owner:g.id,client:g.client,expires});
   refresh.set(digest(r),{owner:g.id,client:g.client,expires:g.expires});
   return {access_token:a,token_type:"Bearer",expires_in:Math.max(0,expires-now()),refresh_token:r,scope:SCOPE,[ISSUED]:{expires,successor:digest(r)}};
 }
 // The same tokens for the same client, with an expiry that reflects the time left.
 const copyResult=result=>{const {[ISSUED]:meta,...rest}=result;return {...rest,expires_in:Math.max(0,meta.expires-now())};};
 const provider={
   clientsStore:{
     getClient:id=>{if(closed)return undefined;if(cimd&&typeof id==="string"&&id.startsWith("https://"))return cimd.resolve(id);reapClients();const entry=clients.get(id);if(!entry)return undefined;entry.lastUsed=now();return entry.metadata;},
     registerClient:c=>{
       reapClients();
       if(closed||clients.size>=MAX_CLIENTS)throw new TemporarilyUnavailableError("Enrollment capacity reached");
       if(typeof c.client_id!=="string"||clients.has(c.client_id)||!Array.isArray(c.redirect_uris)||!c.redirect_uris.length||
         c.redirect_uris.length>4||c.redirect_uris.some(r=>!callbackAllowed(r))||
         c.token_endpoint_auth_method!=="none"||c.client_secret!==undefined||
         c.grant_types?.some(x=>!["authorization_code","refresh_token"].includes(x))||
         c.response_types?.some(x=>x!=="code"))throw new InvalidClientMetadataError("Unsupported client registration");
       const safe=Object.freeze({client_id:c.client_id,client_id_issued_at:c.client_id_issued_at,redirect_uris:Object.freeze([...c.redirect_uris]),
         token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"]});
       clients.set(safe.client_id,{metadata:safe,lastUsed:now()});return safe;
     }
   },
   async authorize(c,p,res){
     await reap();
     if(closed||pending>=maxGrants||(allowReplacement?0:grants.size)+codes.size+pending+exchanging>=maxGrants)throw new TemporarilyUnavailableError("Enrollment capacity reached");
     if(!registeredCallbackAllowed(c.redirect_uris,p.redirectUri)||!opaque(p.codeChallenge)||!sameResource(p.resource)||
       (p.state!==undefined&&(typeof p.state!=="string"||p.state.length>512)))throw new InvalidRequestError("Invalid authorization request");
     scope(p.scopes);
     pending++;let timer;const owner=randomUUID();let issued=false;const controller=new AbortController();pendingControllers.set(owner,controller);pendingClients.set(owner,c.client_id);
     // A closed authorization tab must not leave a live native login pending.
     // Normal response completion is not cancellation.
     const disconnect=()=>{if(!res.writableFinished)controller.abort();};
     const cancelled=new Promise(resolve=>controller.signal.addEventListener("abort",()=>resolve(false),{once:true}));
     res.once?.("close",disconnect);
     if(res.destroyed)disconnect();
     try{
       const request=Object.freeze({request_id:randomUUID(),client_id:c.client_id,redirect_uri:p.redirectUri,resource:target,scope:SCOPE,connection_id:owner,signal:controller.signal});
       const accepted=await Promise.race([Promise.resolve().then(()=>controller.signal.aborted?false:approve(request)),cancelled,new Promise(resolve=>{timer=setTimeout(()=>{controller.abort();resolve(false);},approvalTimeoutMs);})]);
       if(accepted!==true||closed||controller.signal.aborted||res.destroyed)throw new AccessDeniedError("Operator approval required");
       const k=secret();
       codes.set(digest(k),{client:c.client_id,owner,redirect:p.redirectUri,challenge:p.codeChallenge,expires:now()+120});
       const u=new URL(p.redirectUri);u.searchParams.set("code",k);if(p.state!==undefined)u.searchParams.set("state",p.state);
       res.redirect(302,u.href);issued=true;
     }finally{clearTimeout(timer);res.removeListener?.("close",disconnect);pendingControllers.delete(owner);pendingClients.delete(owner);pending--;if(!issued){controller.abort();for(const [k,v] of codes)if(v.owner===owner)codes.delete(k);await onAbandon(owner);}}
   },
   async challengeForAuthorizationCode(c,k){return getCode(c,k).challenge;},
   async exchangeAuthorizationCode(c,k,verifier,redirect,r){
     const v=getCode(c,k);
     if(grants.size>=maxGrants)throw new TemporarilyUnavailableError("Enrollment capacity reached");
     // Pinned SDK performs S256 validation before calling this method.
     // The provider is private and not an independent token endpoint.
     if(redirect!==v.redirect||!sameResource(r))throw new InvalidGrantError("Grant binding mismatch");
     // Consume before awaiting native verification to prevent concurrent replay.
     codes.delete(digest(k));exchanging++;
     let issued=false,timer,abandoned,g=null,out;
     const controller=new AbortController();
     const flight={controller,client:v.client,abandon:()=>abandoned??=Promise.resolve().then(()=>onAbandon(v.owner))};
     exchangeFlights.set(v.owner,flight);
     const cancelled=new Promise(resolve=>controller.signal.addEventListener("abort",()=>resolve(false),{once:true}));
     try{
       const valid=await Promise.race([Promise.resolve().then(()=>controller.signal.aborted?false:validateGrant(v.owner,controller.signal)).catch(()=>false),cancelled,new Promise(resolve=>{timer=setTimeout(()=>{controller.abort();resolve(false);},validationTimeoutMs);})]);
       if(valid!==true||closed||controller.signal.aborted||v.expires<=now())throw new InvalidGrantError("Native authorization unavailable");
       g={id:v.owner,client:v.client,expires:now()+grantTtlSeconds,hard:now()+maxGrantLifetimeSeconds};grants.set(g.id,g);
       const result=issue(g);issued=true;out=result;
     }finally{clearTimeout(timer);try{if(!issued){controller.abort();await flight.abandon();}}finally{exchangeFlights.delete(v.owner);exchanging--;}}
     // Stored only after the exchange flight ended, so a revoke arriving meanwhile takes the normal path and ends the grant.
     await persist();
     if(closed||grants.get(g.id)!==g||g.invalidated===true){
       // Ended meanwhile: a grant that is still held here has no client to use it, so it ends now rather than keep a slot.
       if(grants.get(g.id)===g)await revoke(g.id,closed?"closed":"refresh_failed");
       throw new InvalidGrantError("Native authorization unavailable");
     }
     return copyResult(out);
   },
   async exchangeRefreshToken(c,k,scopes,r){
     if(closed)throw refuse("provider_closed",c);
     if(!opaque(k))throw refuse("invalid_format",c);
     if(!sameResource(r))throw refuse("resource_mismatch",c);
     scope(scopes);
     const hash=digest(k),replayed=spent.get(hash);
     if(replayed?.client===c.client_id){
       // A refresh that is still being validated, or whose successor nobody has used yet, is the same client
       // asking again (parallel request, lost response, reconnect): answer it with the same result. Anything
       // else is a stale or stolen copy: the whole grant ends.
       const live=grants.get(replayed.owner);
       if(live&&live.invalidated!==true&&live.expires>now()){
         if(replayed.flight)return replayed.flight.then(copyResult);
         if(replayed.result&&clock()-replayed.at<=refreshRetryMs&&refresh.has(replayed.result[ISSUED].successor))return copyResult(replayed.result);
       }
       // The answer to a retry is not stored (it holds the new tokens), so after a restart the newest spent token of a live grant,
       // still inside its retry window, can only be refused. It is the same client asking again, not a stolen copy: the grant,
       // which its successor lives in, stays. Anything older, or outside the window, is a replay as before.
       if(live&&live.invalidated!==true&&live.expires>now()&&replayed.restored===true&&!replayed.result&&!replayed.flight&&
         clock()-replayed.at<=refreshRetryMs&&live.spentKeys?.at(-1)===hash)throw refuse("replayed_after_restart",c);
       const why=!live?(ended.get(hash)?.reason??"ended_unknown"):live.invalidated===true?"grant_invalidated":live.expires<=now()?"ended_expired":"replayed";
       await revoke(replayed.owner,"replay");throw refuse(why,c);
     }
     const v=refresh.get(hash),g=v&&grants.get(v.owner);
     if(!v)throw refuse(ended.get(hash)?.reason??"unknown_token",c);
     if(!g)throw refuse("ended_unknown",c);
     if(g.invalidated===true)throw refuse("grant_invalidated",c);
     if(v.client!==c.client_id)throw refuse("client_mismatch",c);
     if(g.expires<=now())throw refuse("ended_expired",c);
     // How many calls a client makes is not a lifetime: a client may refresh before every tool call. A grant ends only by
     // time (sliding idle limit, absolute lifetime), by a client or security revoke, or by a failed native proof.
     // Consume before awaiting proof. A different, later use of this token revokes the grant, and a late
     // successful proof cannot resurrect it.
     refresh.delete(hash);
     // Replay detection needs the spent tokens, so their number must stay bounded however often a client refreshes.
     // Trade-off: a token older than the newest 4096 rotations is still refused, but no longer revokes the grant.
     (g.spentKeys??=[]).push(hash);
     if(g.spentKeys.length>MAX_SPENT_PER_GRANT)spent.delete(g.spentKeys.shift());
     const record={...v,at:clock(),result:null,flight:null};spent.set(hash,record);
     // Requests already in flight on the previous access token may finish; they do not outlive a short grace.
     const grace=now()+accessGraceSeconds;
     for(const a of access.values())if(a.owner===g.id&&a.expires>grace)a.expires=grace;
     const controller=new AbortController();refreshFlights.set(g.id,controller);
     const cancelled=new Promise(resolve=>controller.signal.addEventListener("abort",()=>resolve(false),{once:true}));
     const flight=(async()=>{
       let timer,issued=false;
       try{
         const valid=await Promise.race([Promise.resolve().then(()=>controller.signal.aborted?false:validateGrant(g.id,controller.signal)).catch(()=>false),cancelled,new Promise(resolve=>{timer=setTimeout(()=>{controller.abort();resolve(false);},validationTimeoutMs);})]);
         if(valid!==true||closed||controller.signal.aborted||grants.get(g.id)!==g||g.invalidated===true||g.expires<=now()){
           // Why the proof did not hold, as one fixed word: the grant was ended or closed meanwhile, the proof timed out, or the native side said no.
           refused(closed?"provider_closed":grants.get(g.id)!==g||g.invalidated===true?"ended_during_refresh":g.expires<=now()?"ended_expired":
             controller.signal.aborted?"native_timeout":"native_unavailable",c);
           throw new InvalidGrantError("Native authorization unavailable");
         }
         const result=issue(g);issued=true;record.result=result;await persist();return result;
       }finally{
         clearTimeout(timer);refreshFlights.delete(g.id);record.flight=null;
         if(!issued){controller.abort();await revoke(g.id,"refresh_failed");}
       }
     })();
     record.flight=flight;
     return flight.then(copyResult);
   },
   async verifyAccessToken(k){
     if(closed||!opaque(k))throw new InvalidTokenError("Invalid access token");
     const v=access.get(digest(k)),g=v&&grants.get(v.owner);
     if(!v||!g||g.invalidated===true||v.expires<=now()||g.expires<=now())throw new InvalidTokenError("Invalid access token");
     g.lastUsed=++grantUsage;
     return {token:k,clientId:v.client,scopes:[SCOPE],expiresAt:v.expires,resource:new URL(target),extra:{connection_id:g.id}};
   },
   async revokeToken(c,request){
     const k=request.token;if(!opaque(k))return;
     const v=access.get(digest(k))??refresh.get(digest(k))??spent.get(digest(k));
     if(v?.client===c.client_id)await revoke(v.owner,"client_revoke");
   }
 };
 const timer=setInterval(()=>{void reap().catch(()=>{});},1000);timer.unref();
 return Object.freeze({
  restore,
  grantUsage:id=>grants.get(id)?.lastUsed??0,
  hasGrant:id=>{
   const grant=grants.get(id);
   return !closed&&!!grant&&grant.invalidated!==true&&grant.expires>now();
  },
  // Read-only: which live connection a refresh token presented by this client belongs to, or null. A token that is
  // unknown, expired, issued to another client or of an ended grant belongs to no connection. A token that was just
  // rotated away counts for its own connection, because the same client may retry after a lost response.
  connectionOfRefresh:(token,clientId)=>{
   if(closed||!opaque(token)||typeof clientId!=="string")return null;
   const hash=digest(token),v=refresh.get(hash)??spent.get(hash);
   const g=v&&grants.get(v.owner);
   return v&&g&&v.client===clientId&&g.invalidated!==true&&g.expires>now()?v.owner:null;
  },
  provider,callbackAllowed,registeredCallbackAllowed,httpsOrigins,clientMetadataSupported:cimd!==null,sweep:reap,revokeConnection:revoke,invalidateConnection:id=>{const g=grants.get(id);if(g){g.invalidated=true;void persist();}refreshFlights.get(id)?.abort();const flight=exchangeFlights.get(id);if(flight)flight.controller.abort();},authorizeToken:async k=>{
   try{return (await provider.verifyAccessToken(k)).extra.connection_id;}catch{return null;}
 },close:async()=>{
   closed=true;clearInterval(timer);for(const c of pendingControllers.values())c.abort();for(const f of exchangeFlights.values())f.controller.abort();for(const c of refreshFlights.values())c.abort();const exchangeCleanup=[...exchangeFlights.values()].map(f=>f.abandon());const unexchanged=[...codes.values()].map(v=>v.owner);codes.clear();access.clear();refresh.clear();spent.clear();clients.clear();
   await Promise.allSettled([...grants.keys()].map(id=>revoke(id,"closed")).concat(unexchanged.map(onAbandon),exchangeCleanup));
   await within(saving).catch(()=>{});
 }});
}
