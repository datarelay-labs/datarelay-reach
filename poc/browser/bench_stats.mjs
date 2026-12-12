// Nearest rank is one-based: ceil(percentile * number of samples).
export function latencyStats(samples){
  const sorted=[...samples].sort((a,b)=>a-b);
  const count=sorted.length;
  const rank=percentile=>sorted[Math.ceil(percentile*count/100)-1]??null;
  return {count,min:sorted[0]??null,p50:rank(50),p95:rank(95),p99:rank(99),max:rank(100)};
}
