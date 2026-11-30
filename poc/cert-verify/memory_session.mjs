// D05: the native browser's session must be in-memory. No profile import,
// cookie access/export, persistence or user-controlled partition names.
import {session} from "electron";
import {randomUUID} from "node:crypto";
export function newMemorySession(){
 const ses=session.fromPartition("isoc-native-"+randomUUID(),{cache:false});
 if(ses.isPersistent()!==false||ses.storagePath!==null)throw Error("Persistent native session rejected");
 return ses;
}
export function isMemorySession(ses){return ses.isPersistent()===false&&ses.storagePath===null;}
export async function clearMemorySession(ses){
 let failed=false;
 for(const clear of [()=>ses.closeAllConnections(),()=>ses.clearStorageData(),()=>ses.clearCache()]){
  try{await clear();}catch{failed=true;}
 }
 if(failed)throw Error("Native memory session cleanup incomplete");
}
