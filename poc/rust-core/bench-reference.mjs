// Same synthetic JSON projection contract; no network or actual product data.
import {performance} from "node:perf_hooks";
function project(raw) {
  if (Buffer.byteLength(raw) > 262144) throw Error("oversize");
  const d=JSON.parse(raw)?.data;
  if (!d || typeof d!=="object" || Array.isArray(d) || ![0,1].includes(d.is_dark_site)) throw Error("invalid");
  return {is_dark_site:d.is_dark_site===1};
}
for (const [size,count] of [[128,50000],[65536,5000]]) {
  const input=JSON.stringify({data:{is_dark_site:1,extra:"x".repeat(size)}});
  for(let i=0;i<100;i++) project(input);
  let correct=0;const start=performance.now();
  for(let i=0;i<count;i++) if(project(input).is_dark_site) correct++;
  if(correct!==count) throw Error("incorrect");
  console.log(`bytes=${Buffer.byteLength(input)} iterations=${count} elapsed_ms=${(performance.now()-start).toFixed(3)}`);
}
