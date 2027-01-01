// How a sign-in of the registered product (Stellar Cyber) stays alive, and who may say that it has ended.
//
// The product ends a sign-in that nobody has used for its "Session Idle Timeout" (60 minutes unless an administrator set another
// one, for the system or a tenant). Read from its own web application: two cookies, `….sessionWarning` and `….sessionExpire`, run
// with that time. Input on the page (a press, a key, the wheel, the mouse) asks GET /api/keep_session, at most every 30 seconds,
// and that sets both anew. No other request does: an AI that only reads through the Native API, or only looks at pages, uses the
// product for an hour and is signed out in the middle of it. Every ten seconds the application looks for the two cookies, and when
// they are gone it signs out on the server, which ends the sign-in for every other browser that has it too.
//
// So a call of the AI renews the sign-in the same way the application does for a press of the mouse. Nothing else here does: no
// timer, no save, no person who only watches. A sign-in nobody works with ends when the product's administrator wants it to.
const PATH="/api/keep_session",EVERY_MS=30000,TOLD_MS=600000;

// These run in the page.
async function renew([origin,path]){
  if(location.origin!==origin)return null;
  return (await fetch(path,{credentials:"same-origin",redirect:"error",cache:"no-store"})).status;
}
// "in", "out", or null when the product gave no answer to go by: an error of a server on the way, or none at all.
async function standing(origin){
  if(location.origin!==origin)return null;
  const reply=await fetch("/auth/is_authenticated",{credentials:"same-origin",redirect:"error",cache:"no-store"});
  if(reply.status===401)return "out";
  const said=reply.status===200?(await reply.json())?.isAuthenticated:null;
  return said===true?"in":said===false?"out":null;
}

const within=(promise,ms)=>{
  let timer;
  return Promise.race([promise,new Promise(resolve=>{timer=setTimeout(resolve,ms,null);})]).catch(()=>null).finally(()=>clearTimeout(timer));
};

export function createProductSignIn({context,origin,onDiagnostic=()=>{},onIdle=()=>false,now=Date.now}){
  const {hostname}=new URL(origin);
  let asked=-Infinity,running=null,every=EVERY_MS,offered=true,told,toldAt=-Infinity,until=null,timer,closed=false;
  // The end the product's own cookie gives the sign-in, or null. Only its time is read, never its value.
  const endOf=cookies=>{
    const ends=cookies.filter(({name,domain,expires})=>/(?:^|\.)sessionExpire$/u.test(name)&&expires>0&&
      (domain===hostname||domain.startsWith(".")&&("."+hostname).endsWith(domain))).map(({expires})=>expires*1000);
    return ends.length?Math.max(...ends):null;
  };
  // A browser that rests longer than that would have its application sign everybody out. It is closed a little before: what is
  // saved stays, and the next call opens it from there.
  function watch(wait){
    clearTimeout(timer);
    if(closed||until===null)return;
    timer=setTimeout(async()=>{
      const was=until;
      await look();
      // A person who has the browser, or a call that runs, keeps it. It is looked at again.
      if(!closed&&until===was&&until-now()<=margin()+50&&onIdle()===false)watch(5000);
    },wait??Math.max(0,Math.min(until-now()-margin(),2147483647)));
    timer.unref?.();
  }
  const margin=()=>Math.min(30000,every);
  async function look(){
    const before=until,cookies=await within(Promise.resolve().then(()=>context.cookies(origin)),2000);
    if(cookies===null)return;
    until=endOf(cookies);
    if(until!==null&&(before===null||until>before+1000))every=Math.max(250,Math.min(EVERY_MS,(until-now())/5));
    if(until!==before)watch();
  }
  async function ask(page){
    const status=await within(page.evaluate(renew,[origin,PATH]),5000);
    // A product that does not know the request has no such idle time.
    if(status===404)offered=false;
    if(status===200)await look();
    // For the journal: a new answer at once, the same one every ten minutes.
    if(status!==told||now()-toldAt>=TOLD_MS){
      told=status;
      toldAt=now();
      onDiagnostic({kind:"sign_in_renewed",status:status??0,...(until===null?{}:{left_s:Math.max(0,Math.round((until-now())/1000))})});
    }
    return status;
  }
  return Object.freeze({
    /** A call of the AI uses the product. Resolves when the sign-in is renewed, or need not be. */
    used(page){
      if(closed||!offered)return Promise.resolve();
      if(!running&&now()-asked>=every){
        asked=now();
        running=ask(page).finally(()=>{running=null;});
      }
      return running??Promise.resolve();
    },
    /** The application has just done it itself. */
    renewed(){asked=now();void look();},
    standing:page=>within(page.evaluate(standing,origin),3000),
    look,endOf,path:PATH,
    close(){closed=true;clearTimeout(timer);}
  });
}
