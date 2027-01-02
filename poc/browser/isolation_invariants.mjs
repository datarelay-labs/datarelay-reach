import assert from "node:assert/strict";

// Shared safety invariants for an answer given while the sign-in (credential isolation) check cannot finish.
//
// There are two answers and each has one meaning:
//   STILL_LOADING  the main frame is waiting for exactly one next document (cause "navigation_pending"); nothing can be
//                  read yet and the same read works once the document has arrived.
//   FORBIDDEN      isolation could not be established and the page is not in that single, ordinary loading state
//                  (a page that keeps replacing itself, an unreadable tree, an error); waiting longer is not promised.
// Both carry credential_isolation:"unavailable" and nothing of the page. The exact bodies are compared, so any added
// field (an entry, a text, a reference, a URL of the page) fails.
export const forbidden=Object.freeze({status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});
export const stillLoading=Object.freeze({status:"STILL_LOADING",data:{reason:"document_loading",credential_isolation:"unavailable"}});
export const loadingCause="navigation_pending";

// What else it may say is how far things are, in fixed words: the page is loading, and what to do next. Nothing of the page.
function withoutProgress(result,label){
 if(!result?.data?.progress)return result;
 const {progress,...data}=result.data,{next,...told}=progress;
 assert.equal(told.screen,"loading",label+"a page that is awaited is loading: "+JSON.stringify(progress));
 for(const value of Object.values(told))assert.ok(["sent","unknown","loading"].includes(value),label+JSON.stringify(progress));
 assert.match(next,/^wait with browser_ready/u);
 return {...result,data};
}
// Which of the two a read answered, after its exact body was checked.
export function deniedRead(result,label=""){
 const text=JSON.stringify(result);
 if(result?.status==="STILL_LOADING"){assert.deepEqual(withoutProgress(result,label),stillLoading,label+text);return "loading";}
 assert.deepEqual(result,forbidden,label+text);
 return "forbidden";
}

const dispatchedKeys=new Set(["reason","credential_isolation","effect","outcome_facts","downloads","downloads_pending","download_failures","page_ids","opened_pages"]);
// The action reached the page. It says so (effect dispatched, one fact), never claims a result, never carries page data.
export function deniedAction(result,label=""){
 if(result?.data?.reason==="document_loading")result=withoutProgress(result,label);
 const text=JSON.stringify(result);
 assert.equal(result?.status,"OUTCOME_UNVERIFIED",label+text);
 for(const key of Object.keys(result.data))assert.ok(dispatchedKeys.has(key),label+"unexpected "+key+": "+text);
 assert.equal(result.data.credential_isolation,"unavailable",label+text);
 assert.equal(result.data.effect,"dispatched",label+text);
 assert.deepEqual(result.data.outcome_facts,{dispatched:true},label+text);
 assert.ok(["document_loading","credential_isolation_unavailable"].includes(result.data.reason),label+text);
 return result.data.reason==="document_loading"?"loading":"forbidden";
}

// The answer must agree with the cause the scan journalled for it: loading exactly when one document was awaited.
export function causesOf(diagnostics,from=0){
 const events=diagnostics.slice(from).filter(event=>event.kind==="isolation_denied");
 assert.ok(events.length>=1,"a refused call journals its cause");
 return events.map(event=>event.cause);
}
export function assertAnswerMatchesCause(kind,diagnostics,from=0){
 const causes=causesOf(diagnostics,from);
 for(const cause of causes){
  if(kind==="loading")assert.equal(cause,loadingCause,"STILL_LOADING only while one document is awaited");
  else assert.notEqual(cause,loadingCause,"FORBIDDEN is never a plain loading document");
 }
 return causes;
}

// Nothing the page holds may appear in a refused answer, nor a credential anywhere.
export function assertNothingExposed(values,{secrets=[],pageWords=[]}={}){
 const text=JSON.stringify(values);
 for(const secret of secrets)assert.equal(text.includes(secret),false,"credential exposed: "+secret);
 for(const word of pageWords)assert.equal(text.includes(word),false,"page data returned: "+word);
}
