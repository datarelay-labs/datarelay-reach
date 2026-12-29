// Nearest rank is one-based: ceil(percentile * number of samples).
export function latencyStats(samples){
  const sorted=[...samples].sort((a,b)=>a-b);
  const count=sorted.length;
  const rank=percentile=>sorted[Math.ceil(percentile*count/100)-1]??null;
  return {count,min:sorted[0]??null,p50:rank(50),p95:rank(95),p99:rank(99),max:rank(100)};
}
// A measurement of nothing says nothing: how often has to be a whole number of at least one.
export function repetitions(value){
  const count=Number(value);
  if(!Number.isSafeInteger(count)||count<1)throw Error("Repetitions have to be a whole number from 1: "+value);
  return count;
}
// Numbers of a run in which something went wrong are not a result. The run says what, and ends as failed.
export function finish(problems){
  if(!problems.length)return 0;
  console.error("BENCH FAILED\n"+problems.join("\n"));
  return 1;
}
