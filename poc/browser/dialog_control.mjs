import {randomUUID} from "node:crypto";

// JavaScript dialogs (alert, confirm, prompt, beforeunload) for one page.
//
// A page that opens a dialog stops its script and every browser command that needs the page, so a dialog the caller
// cannot see makes the next call hang. This owner of the page's "dialog" event therefore decides, for each kind,
// whether the caller has anything to decide:
// - alert has nothing to decide, so it is accepted, recorded and reported, never silent;
// - beforeunload is accepted too, so that the navigation the caller asked for happens, unless the owner of the page holds it
//   (holdBeforeUnload): while the AI drives the page, leaving may throw away the user's unsaved work, so it is asked like a
//   confirm: accept leaves, dismiss stays, and a prompt nobody answers stays on the page;
// - confirm and prompt change what the page does next, so they wait for an explicit accept or dismiss; the action
//   that opened one returns at once with the dialog (guard), and a dialog nobody answers is dismissed after
//   timeoutMs, which is the cancel the page would have seen without any caller.
// Every end is recorded when the browser has confirmed it. Until then a dialog is "answering", and one the browser could not
// answer (it was gone, the page ended) is "failed": nobody is told that something was accepted that was not.
// The dialog_id belongs to this page's control object; another session's control does not know it.
const messageLimit=500,recentLimit=8,inputLimit=1000;
const clip=value=>typeof value==="string"?value.slice(0,messageLimit):"";

export function createDialogControl(page,{timeoutMs=30000,holdBeforeUnload=()=>false}={}){
 const recent=[],unreported=[],waiters=new Set(),answering=new Set();
 let pending=null,detached=null;
 const view=record=>({dialog_id:record.dialog_id,type:record.type,message:record.message,state:record.state,
   ...(record.type==="prompt"?{default_value:record.default_value}:{})});
 function remember(record,state){
  record.state=state;
  recent.unshift(record);
  recent.length=Math.min(recent.length,recentLimit);
 }
 // Answers without a caller. The record changes its state when the browser has done it.
 async function answer(record,act,state){
  remember(record,"answering");
  const done=(async()=>{try{await act();record.state=state;}catch{record.state="failed";}})();
  answering.add(done);
  try{await done;}finally{answering.delete(done);}
 }
 async function expire(record){
  if(pending?.record!==record)return;
  const {dialog}=pending;
  pending=null;
  await answer(record,()=>dialog.dismiss(),"timed_out_dismissed");
 }
 // The answers that are on their way, within a bound: a page that has gone never confirms.
 async function answered(ms=1000){
  if(!answering.size)return;
  let timer;
  await Promise.race([Promise.allSettled([...answering]),new Promise(resolve=>{timer=setTimeout(resolve,ms);timer.unref?.();})]);
  clearTimeout(timer);
 }
 async function onDialog(dialog){
  const type=dialog.type();
  const record={dialog_id:randomUUID(),type,message:clip(dialog.message()),state:"pending",
    default_value:type==="prompt"?clip(dialog.defaultValue()):undefined};
  if(type==="alert"||(type==="beforeunload"&&!holdBeforeUnload())){
   unreported.push(record);
   unreported.splice(0,Math.max(0,unreported.length-recentLimit));
   await answer(record,()=>dialog.accept(),"auto_accepted");
   return;
  }
  // A page cannot open a second dialog while one is open; if it ever does, the earlier answer is not guessed.
  if(pending){await answer(record,()=>dialog.dismiss(),"dismissed");return;}
  const timer=setTimeout(()=>{void expire(record);},timeoutMs);
  timer.unref?.();
  pending={record,dialog,timer};
  for(const wake of [...waiters])wake(view(record));
 }
 page.on("dialog",onDialog);

 const current=()=>pending?view(pending.record):null;
 // Runs an action that may open a dialog. The action's own promise stalls while a dialog is open, so the first
 // dialog ends the wait; the action is kept (detached) so that a later answer can report how it finished.
 function detach(action){
  const before=detached,kept=action.then(value=>value,()=>null);
  detached=before?Promise.all([before,kept]).then(([,value])=>value):kept;
 }
 function guard(action){
  // An action that was begun while a dialog waits goes on behind it like the one that opened it.
  if(pending){detach(action);return Promise.resolve({dialog:current()});}
  return new Promise((resolve,reject)=>{
   const wake=shown=>{waiters.delete(wake);detach(action);resolve({dialog:shown});};
   waiters.add(wake);
   action.then(async value=>{waiters.delete(wake);await answered();resolve({value});},error=>{waiters.delete(wake);reject(error);});
  });
 }
 // Lets the action that opened a dialog finish before the next command touches the page, within a bound.
 async function quiesce(ms=3000){
  const running=detached;
  if(!running)return null;
  let timer;
  const outcome=await Promise.race([running,new Promise(resolve=>{timer=setTimeout(()=>resolve(undefined),ms);timer.unref?.();})]);
  clearTimeout(timer);
  if(outcome!==undefined&&detached===running)detached=null;
  return outcome??null;
 }
 // Whether the action a dialog interrupted is over. It goes on when the dialog is answered, and nothing else may act beside it.
 const settled=()=>detached===null;
 const take=()=>unreported.splice(0).map(view);
 const status=()=>({pending:current(),recent:recent.map(view)});

 async function respond(action,id,text){
  if(!pending||pending.record.dialog_id!==id){
   const earlier=recent.find(record=>record.dialog_id===id);
   return earlier?{status:"DIALOG_NOT_PENDING",data:{dialog:view(earlier)}}:{status:"DIALOG_UNKNOWN"};
  }
  if(text!==undefined&&(action!=="accept"||pending.record.type!=="prompt"))return {status:"INVALID_INPUT"};
  const {record,dialog,timer}=pending;
  clearTimeout(timer);
  pending=null;
  try{
   if(action==="accept")await dialog.accept(record.type==="prompt"?text??record.default_value:undefined);
   else await dialog.dismiss();
  }catch{
   remember(record,"failed");
   return {status:"DIALOG_UNAVAILABLE",data:{dialog:view(record)}};
  }
  remember(record,action==="accept"?"accepted":"dismissed");
  const finished=await quiesce();
  const facts=finished?.data?.outcome_facts;
  // The answer is in; what the action behind the dialog came to is another matter, and may still be open.
  return {status:"OK",data:{dialog:view(record),...(facts?{outcome_facts:facts}:settled()?{}:{outcome_facts:{action_running:true}})}};
 }
 function dispose(){
  page.off("dialog",onDialog);
  waiters.clear();
  if(!pending)return;
  const {record,dialog,timer}=pending;
  clearTimeout(timer);
  pending=null;
  void answer(record,()=>dialog.dismiss(),"dismissed_on_close");
 }
 page.once("close",dispose);
 return Object.freeze({current,guard,quiesce,settled,take,status,respond,dispose});
}

const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
// The only shapes the dialog tool accepts: status (nothing else), dismiss (dialog_id), accept (dialog_id, text for a prompt).
export function parseDialogInput(input){
 if(!input||Object.getPrototypeOf(input)!==Object.prototype)return null;
 const keys=Object.keys(input);
 if(!keys.every(key=>["action","dialog_id","text"].includes(key)))return null;
 const {action,dialog_id,text}=input;
 if(action==="status")return keys.length===1?{action}:null;
 if(action!=="accept"&&action!=="dismiss")return null;
 if(typeof dialog_id!=="string"||!uuid.test(dialog_id))return null;
 if(text!==undefined&&(action!=="accept"||typeof text!=="string"||text.length>inputLimit))return null;
 return {action,dialog_id,...(text!==undefined?{text}:{})};
}
