// Q2 only. Pre-provision isolated signed-in sessions. Never emit request or response bodies.
import {open} from 'node:fs/promises';
import {constants} from 'node:fs';
import {createInterface} from 'node:readline';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';

class Refusal extends Error {}
const check = (ok, reason) => { if (!ok) throw new Refusal(reason); };
const digest = work => createHash('sha256').update(work).digest('hex').slice(0,8);
const parallel = async tasks => {
  const results = await Promise.allSettled(tasks);
  const failure = results.find(r => r.status === 'rejected');
  if (failure) throw failure.reason;
  return results.map(r => r.value);
};
let serial = 0;
async function call(c, name, args) {
  const id = ++serial;
  const response = await fetch(new URL('/mcp', c.origin), {
    method:'POST', redirect:'error', headers:{
      'content-type':'application/json', accept:'application/json, text/event-stream',
      'mcp-session-id':c.session, 'mcp-protocol-version':'2025-06-18', authorization:'Bearer '+c.bearer
    }, body: JSON.stringify({jsonrpc:'2.0',id,method:'tools/call',params:{name,arguments:args}})
  });
  check(response.ok,'transport');
  const text = await response.text();
  const message = JSON.parse(response.headers.get('content-type')?.includes('text/event-stream')
    ? text.split('\n').filter(line=>line.startsWith('data:')).at(-1)?.slice(5) : text);
  check(message.id === id && message.result,'rpc');
  const r = message.result;
  const value = r.structuredContent ?? JSON.parse(r.content.find(x=>x.type==='text').text);
  return {ok:!r.isError && (!value.status || value.status==='OK'),value};
}
async function health(origin) {
  const r=await fetch(new URL('/health',origin),{redirect:'error'});
  check(r.ok,'health');
  const {capacity,artifacts}=await r.json();
  check(capacity && Array.isArray(artifacts?.sessions),'telemetry disabled');
  return {...capacity,owners:artifacts.sessions.map(({member,work})=>({member,work}))};
}
async function capture(c, engine) {
  const start=performance.now();
  const args={work_session:c.work,site_id:c[engine],kind:'viewport'};
  if(engine==='web') args.page_id=c.page;
  const answer=await call(c,'browser_capture',args);
  check(answer.ok && JSON.stringify(answer.value).includes(c.work),'capture');
  const id=/"(?:artifact_id|id)":"([0-9a-f-]{36})"/u.exec(JSON.stringify(answer.value))?.[1];
  check(id,'artifact');
  return {engine,ms:performance.now()-start,id};
}
async function stage({members,origin,probeSite,rounds},n) {
  check(members.length===n && Number.isInteger(rounds) && rounds>0,'matrix');
  for (const k of ['member','work','session']) check(new Set(members.map(m=>m[k])).size===n,'identity');
  for(const c of members){
    c.origin=origin;
    check(c.bearer && c.session && c.page && c.web && c.rdp && /^ws_[a-f0-9]{32}$/.test(c.work),'fixture');
    const own=await call(c,'work_list',{});
    check(own.ok && JSON.stringify(own.value).includes(c.work),'ownership');
  }
  const before=await health(origin);
  check(new Set(before.owners.map(r=>r.member)).size===n && members.every(c=>before.owners.some(r=>r.work===digest(c.work) && r.member===digest(c.member))),'distinct owners');
  check(before.used===2*n && before.limit===before.used,'dedicated capacity');
  const samples=[];
  const start=performance.now();
  for(let i=0;i<rounds;i++){
    const batch=await parallel(members.flatMap(c=>['web','rdp'].map(engine=>capture(c,engine))));
    samples.push(...batch);
    check(new Set(batch.map(x=>x.id)).size===2*n,'artifact collision');
    await parallel(members.map(async(c,j)=>{
      for(const [k,engine] of ['web','rdp'].entries()){
        const list=await call(c,'artifact_list',{site_id:c[engine],work_session:c.work});
        const text=JSON.stringify(list.value);
        check(list.ok && batch.every((a,index)=>text.includes(a.id)===(index===2*j+k)),'artifact isolation');
      }
      if(n>1){
        const cross=await call(c,'desktop_list',{work_session:members[(j+1)%n].work});
        check(!cross.ok && JSON.stringify(cross.value).includes('work_session_unknown'),'foreign Work');
      }
    }));
  }
  const elapsed=performance.now()-start;
  const full=await health(origin);
  for(const c of members) for(const engine of ['web','rdp']){
    const rows=full[engine].filter(r=>r.work===digest(c.work));
    check(rows.length===1 && ['cpu_ticks','rss_bytes','payload_bytes','fds','processes'].every(k=>Number.isSafeInteger(rows[0][k])),'incomplete telemetry');
  }
  const first=members[0];
  const probe={site_id:probeSite,work_session:first.work};
  check(probeSite && probeSite!==first.web && probeSite!==first.rdp,'probe');
  const denial=await call(first,'site_login',probe);
  check(!denial.ok && (await health(origin)).refused>full.refused,'capacity refusal');
  await parallel(members.flatMap(c=>['web','rdp'].map(engine=>capture(c,engine))));
  const closed=await call(first,'desktop_close',{target:first.rdp,work_session:first.work});
  check(closed.ok,'release');
  const released=await health(origin);
  check(released.used===full.used-1 && released.released>full.released,'cleanup');
  const opened=await call(first,'site_login',probe);
  const reused=await health(origin);
  check(opened.ok && reused.used===full.used && reused.reused>released.reused,'reuse');
  const latency={};
  for(const engine of ['web','rdp']){
    const times=samples.filter(s=>s.engine===engine).map(s=>s.ms).sort((a,b)=>a-b);
    latency[engine]=[.5,.95].map(p=>times[Math.ceil(times.length*p)-1]);
  }
  return {n,latency,operationsPerSecond:samples.length*1000/elapsed,before,full,released,reused};
}
async function main(){
  check(process.env.REACH_ARCH10_Q2==='approved','approval');
  const started=performance.now();
  const input=process.argv[2];
  const files=input==='-' ? createInterface({input:process.stdin,terminal:false}) : [input];
  let cycles=0;
  for await(const file of files) {
  const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  let config;
  try {
  const info=await handle.stat();
  check(info.isFile() && !(info.mode&0o077) && info.uid===process.getuid(),'private fixture');
  config=JSON.parse(await handle.readFile('utf8'));
  } finally {await handle.close();}
  check(config.disposable===true,'dedicated fixtures required');
  for(const n of [1,5,10]){
    const fixture=config[n];
    check(/^https:\/\/[a-zA-Z0-9.-]+(?::\d+)?$/.test(fixture.origin),'origin');
    check(fixture.members.length===n && fixture.members.every(m=>m.member && m.work && m.bearer && m.session),'incomplete stage');
    try { console.log(JSON.stringify(await stage(fixture,n))); }
    finally {
      await parallel(fixture.members.map(async c=>{
        check((await call({...c,origin:fixture.origin},'work_close',{work_session:c.work})).ok,'close');
      }));
      check((await health(fixture.origin)).used===0,'leaked slots');
    }
  }
  cycles++;
  }
  check(cycles>0,'no cycles');
  console.log(JSON.stringify({cycles,elapsedMs:performance.now()-started,qualified:false}));
}
main().catch(error=>{
  console.error('ARCH-10 incomplete',error instanceof Refusal ? error.message : 'transport or fixture failure');
  process.exitCode=1;
});
