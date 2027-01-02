import test from 'node:test';
import assert from 'node:assert/strict';
import {collectPages,collectNativeEvents} from './collector.mjs';
const row=id=>({alert:{id,index:'aella-ser-2026.12.15'},timestamp:1500});
const page=(items,next,total=null,snapshot=null)=>({status:'OK',items,next,total,snapshot});
const base={initial:0,limit:2,maxPages:10,maxItems:20,key:r=>r.alert.id};
const run=(pages,options={})=>collectPages({...base,...options,fetchPage:async()=>pages.shift()});
test('stable cursor proves complete only with distinct rows and consistent snapshot/total',async()=>{
 const r=await run([page([row('a'),row('b')],'opaque-2',3,'snap'),page([row('c')],null,3,'snap')]);
 assert.equal(r.coverage,'complete');assert.equal(r.items.length,3);assert.equal(r.total,3);
});
test('unstable or missing snapshot remains unverified even at terminal page',async()=>{
 for(const pages of [[page([row('a')],null,1,null)],[page([row('a')],1,2,'a'),page([row('b')],null,2,'b')]]){
  const r=await run(pages);assert.equal(r.coverage,'unverified');
 }
});
test('duplicates, changing totals and loops cannot produce false complete',async()=>{
 const d=await run([page([row('a'),row('b')],1,3,'s'),page([row('b')],null,3,'s')]);
 assert.equal(d.coverage,'unverified');assert.equal(d.duplicates,1);assert.equal(d.items.length,2);
 const t=await run([page([row('a')],1,2,'s'),page([row('b')],null,3,'s')]);assert.equal(t.coverage,'unverified');assert.equal(t.total,null);
 const l=await run([page([row('a')],0,1,'s')]);assert.equal(l.reason,'cursor_loop');assert.equal(l.coverage,'partial');
});
test('bounds and partial failures keep explicit coverage; denial discards earlier rows',async()=>{
 const r=await run([page([row('a'),row('b')],1,4,'s')],{maxPages:1});assert.equal(r.reason,'page_limit');assert.equal(r.coverage,'partial');
 const f=await run([page([row('a')],1,2,'s'),{status:'UPSTREAM_TIMEOUT'}]);assert.equal(f.coverage,'partial');assert.equal(f.items.length,1);assert.equal(f.reason,'UPSTREAM_TIMEOUT');
 const d=await run([page([row('a')],1,2,'s'),{status:'FORBIDDEN'}]);assert.deepEqual(d,{status:'FORBIDDEN'});
});
test('malformed pages, impossible counts, and missing keys never prove complete',async()=>{
 for(const p of [page([row('a'),row('b'),row('c')],null,3,'s'),page([row('a')],null,-1,'s'),page([row('a')],{},1,'s')])assert.equal((await run([p])).status,'UPSTREAM_ERROR');
 assert.equal((await run([page([row('a')],null,2,'s')])).coverage,'unverified');
 assert.equal((await run([page([{}],null,1,'s')],{key:()=>null})).coverage,'unverified');
});
test('native event adapter preserves one-hour/500-row limits and does not claim a snapshot',async()=>{
 const seen=[];const r=await collectNativeEvents({start:1000,end:2000,min_score:70},async(_name,args)=>{
  seen.push(args);return {status:'OK',data:{items:[{...row('a'),score:80}],window_start:1000,window_end:2000,offset:args.offset,limit:args.limit,pagination:'unstable_snapshot',completeness:'unverified'}};
 });
 assert.equal(r.coverage,'unverified');assert.equal(seen.length,1);assert.equal(seen[0].limit,50);assert.equal(seen[0].min_score,70);
 let calls=0;const full=await collectNativeEvents({start:1000,end:2000},async(_,a)=>{calls++;return {status:'OK',data:{items:Array.from({length:a.limit},(_,i)=>row('e'+(a.offset+i))),window_start:1000,window_end:2000,offset:a.offset,limit:a.limit,pagination:'unstable_snapshot',completeness:'unverified'}};});
 assert.equal(calls,10);assert.equal(full.items.length,500);assert.equal(full.coverage,'partial');assert.equal(full.reason,'page_limit');
});
test('native event adapter rejects wrong window, offset and out-of-scope scores',async()=>{
 for(const change of [{window_start:999},{offset:1},{items:[{...row('a'),score:10}]}]){
  const r=await collectNativeEvents({start:1000,end:2000,min_score:70},async(_,a)=>({status:'OK',data:{items:[],window_start:1000,window_end:2000,offset:a.offset,limit:a.limit,pagination:'unstable_snapshot',completeness:'unverified',...change}}));assert.equal(r.status,'UPSTREAM_ERROR');
 }
});

test('native collector deduplicates exact SER references but refuses contradictory or moving pages',async()=>{
 const run=async mode=>collectNativeEvents({start:1000,end:2000,min_score:70},async(_,a)=>{
  const items=a.offset===0?Array.from({length:50},(_,i)=>({...row('e'+i),timestamp:1800,score:80})):
   [{...row('e49'),timestamp:mode==='movement'?1900:1800,score:mode==='conflict'?85:80},
    {...row('e49'),alert:{id:'e49',index:'aella-ser-other'},timestamp:1700,score:80},{timestamp:1600,score:75}];
  return {status:'OK',data:{items,window_start:1000,window_end:2000,offset:a.offset,limit:a.limit,pagination:'unstable_snapshot',completeness:'unverified'}};
 });
 const r=await run('ok');
 assert.equal(r.pages,2);assert.equal(r.collected,52);assert.equal(r.duplicates,1);assert.equal(r.unkeyed,1);assert.equal(r.coverage,'unverified');
 for(const m of ['movement','conflict'])assert.deepEqual(await run(m),{status:'REVISION_CHANGED'});
});

test('selected collector retains explicit row scope, rejects a foreign later page and preserves deduplication',async()=>{
 const run=mode=>collectNativeEvents({start:1000,end:2000},async(_,a)=>{
  const rows=a.offset===0?Array.from({length:50},(_,i)=>({...row('e'+i),tenantid:'tenant-a'})):
   [{...row('e49'),tenantid:mode==='foreign'?'tenant-b':'tenant-a'},{timestamp:1000,tenantid:'tenant-a'}];
  return {status:'OK',data:{items:rows,selected_tenant_id:'tenant-a',execution_authority:'unverified',
    window_start:1000,window_end:2000,offset:a.offset,limit:a.limit,pagination:'unstable_snapshot',completeness:'unverified'}};
 },{selectedTenant:'tenant-a'});
 const good=await run('ok');assert.equal(good.collected,51);assert.equal(good.duplicates,1);
 assert.equal(good.unkeyed,1);assert.ok(good.items.every(r=>r.tenantid==='tenant-a'));
 assert.deepEqual(await run('foreign'),{status:'FORBIDDEN'});
 assert.deepEqual(await collectNativeEvents({start:1000,end:2000},()=>assert.fail('unexpected request'),{selectedTenant:'all-tenants'}),{status:'INVALID_INPUT'});
});

test("native collector preserves padded SER references, rejects mismatched embedded index",async()=>{
 const id="12345678-1234-4123-8123-123456789abc1797468000000-"+btoa("aella-ser-fixture");
 const run=index=>collectNativeEvents({start:1000,end:2000},async(_,a)=>({status:"OK",data:{
   items:[{alert:{id,index},timestamp:1500}],window_start:1000,window_end:2000,offset:a.offset,limit:a.limit,pagination:"unstable_snapshot",completeness:"unverified"}}));
 const good=await run("aella-ser-fixture");
 assert.equal(good.status,"OK");assert.equal(good.items[0].alert.id,id);
 assert.equal((await run("aella-ser-other")).status,"UPSTREAM_ERROR");
});
