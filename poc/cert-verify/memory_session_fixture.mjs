// Credential-free D05 proof with synthetic non-secret canaries and real
// anonymous AIO bindings. Never inspect the product's cookies or storage.
import {newMemorySession,isMemorySession,clearMemorySession} from "./memory_session.mjs";
import {openNativeBinding} from "./native_binding.mjs";
export async function verifyMemorySessions(){
 const a=newMemorySession(),b=newMemorySession(),fresh=newMemorySession();
 const url="https://memory-fixture.invalid/",name="isoc_fixture_marker";
 // This reserved .invalid URL is never requested. The cookies are fictional
 // markers, not login credentials or sessions. No product cookie inspection.
 const has=async s=>(await s.cookies.get({url,name})).length===1;
 let x,y;
 try{
  await a.cookies.set({url,name,value:"fixture-A",secure:true,httpOnly:true,expirationDate:Math.floor(Date.now()/1000)+600});
  const isolated=await has(a)&&!await has(b)&&!await has(fresh);
  await b.cookies.set({url,name,value:"fixture-B",secure:true,httpOnly:true});
  await clearMemorySession(a);
  const cleanup_isolated=!await has(a)&&await has(b)&&!await has(fresh);
  await clearMemorySession(b);
  const all_cleared=!await has(a)&&!await has(b)&&!await has(fresh);
  const cfg={origin:"https://remote.isoc.ooo:6002",pin:"sha256//S/tCRfR+wX9Nb97J9qu/TbEC1lcyWws9sH98AzwMQgg=",account:"admin",readOnly:true};
  x=await openNativeBinding(cfg);y=await openNativeBinding(cfg);
  const aio_memory_only=x.stats().memory_only===true&&y.stats().memory_only===true;
  const aio_anonymous=(await x.proof.status()).authenticated===false&&(await y.proof.status()).authenticated===false;
  const aio_protected_denied=(await x.anonymousDenial()).denied===true&&(await y.anonymousDenial()).denied===true;
  await x.dispose();const independent_close=(await x.proof.status()).binding_invalid===true&&(await y.proof.status()).authenticated===false&&(await y.anonymousDenial()).denied===true;
  await y.dispose();const closed=(await y.proof.status()).binding_invalid===true;
  const report={memory_partitions:[a,b,fresh].every(isMemorySession),synthetic_canary_isolation:isolated,synthetic_cleanup_isolated:cleanup_isolated,synthetic_all_cleared:all_cleared,aio_memory_only,aio_anonymous,aio_protected_denied,independent_close,closed};
  return {...report,credentials_submitted:false,pass:Object.values(report).every(Boolean)};
 }finally{await Promise.allSettled([x?.dispose(),y?.dispose(),clearMemorySession(a),clearMemorySession(b),clearMemorySession(fresh)]);}
}
