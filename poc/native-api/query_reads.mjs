// Shared ATH preview and saved-query historical-read semantics. These are
// the existing limited contracts, not a claim of compound query support.
// The legacy transport remains a migration witness until worker integration.
const safeWindow=({start,end})=>Number.isSafeInteger(start)&&Number.isSafeInteger(end)&&start>=0&&end>start&&
 end-start<=3600000&&end<=Date.now();
const sameResult=(args,data)=>data.id===args.id&&data.window_start===args.start&&data.window_end===args.end&&
 Number.isSafeInteger(data.reported_total)&&data.reported_total>=0&&
 data.match_observed===(data.reported_total>0)&&data.completeness==="unverified";
const rule=checkResult=>Object.freeze({checkInput:safeWindow,checkResult});
export const queryReadHandlers=Object.freeze({
 "query.saved.test":rule(sameResult),
 "ath.query.preview":rule((args,data)=>sameResult(args,data)&&Number.isSafeInteger(data.minimum_hits)&&
  data.minimum_hits>0&&data.threshold_met===(data.reported_total>=data.minimum_hits))
});
