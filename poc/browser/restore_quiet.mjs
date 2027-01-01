// Decides whether a restored page stays free of a sign-in form long enough to be trusted as signed in.
//
// A scan has three outcomes: it found a credential form or login page ("login"), it found none ("quiet"), or it could not
// conclude because the page was changing under it or its own code held its thread ("unproven": isolation unavailable, page_busy,
// page_unresponsive). Only "login" is evidence against the restore. "Unproven" is retried, but the last scan has to be "quiet", so a page
// that never lets a scan conclude is still not trusted. Everything here is bounded: the window plus at most `extra` further scans, none of
// them begun after `patienceMs`.
//
// An application that starts by asking its server whether the person is still signed in draws nothing until it knows. An empty page
// ("blank") is therefore no answer either: the window goes on until the page shows something, which is then looked at for
// `settledMs`, and for at most `blankMs`. A page that stays empty for that long is no sign-in form, so the browser may be used; but
// nothing was seen that speaks for the sign-in either, and the answer says which it was: "quiet" (a page without a sign-in form),
// "blank" (nothing to see), false (a sign-in form), or null (it could not be told, which is no word against the sign-in).
const unprovenDenial=denial=>denial?.data?.credential_isolation==="unavailable"||["page_busy","page_unresponsive"].includes(denial?.data?.reason);
const classify=({count=0,denial,blank=false}={})=>denial?(unprovenDenial(denial)?"unproven":"login"):count>0?"login":blank?"blank":"quiet";

export async function waitUntilQuiet({scan,settle,sleep,now=Date.now,windowMs=2500,pauseMs=500,extra=3,blankMs=15000,settledMs=1000,patienceMs=24000}){
 const began=now();
 let last=classify(await scan());
 if(last==="login")return false;
 await settle();
 const latest=now()+blankMs;
 for(let end=now()+windowMs;now()<end||last==="blank"&&now()<latest;){
  await sleep(pauseMs);
  const before=last;
  last=classify(await scan());
  if(last==="login")return false;
  if(before==="blank"&&last!=="blank")end=Math.max(end,now()+settledMs);
 }
 for(let more=0;more<extra&&last==="unproven"&&now()-began<patienceMs;more++){
  await sleep(pauseMs);
  last=classify(await scan());
  if(last==="login")return false;
 }
 return last==="unproven"?null:last;
}
