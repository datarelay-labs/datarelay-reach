// Decides whether a restored page stays free of a sign-in form long enough to be trusted as signed in.
//
// A scan has three outcomes: it found a credential form or login page ("login"), it found none ("quiet"), or it could not
// conclude because the page was changing under it ("unproven": the isolation-unavailable denial). Only "login" is evidence
// against the restore. "Unproven" is retried, but the last scan has to be "quiet", so a page that never lets a scan conclude
// is still not trusted. Everything here is bounded: the window plus at most `extra` further scans.
const unprovenDenial=denial=>denial?.data?.credential_isolation==="unavailable";
const classify=({count=0,denial}={})=>denial?(unprovenDenial(denial)?"unproven":"login"):count>0?"login":"quiet";

export async function waitUntilQuiet({scan,settle,sleep,now=Date.now,windowMs=2500,pauseMs=500,extra=3}){
 let last=classify(await scan());
 if(last==="login")return false;
 await settle();
 for(const end=now()+windowMs;now()<end;){
  await sleep(pauseMs);
  last=classify(await scan());
  if(last==="login")return false;
 }
 for(let more=0;more<extra&&last==="unproven";more++){
  await sleep(pauseMs);
  last=classify(await scan());
  if(last==="login")return false;
 }
 return last==="quiet";
}
