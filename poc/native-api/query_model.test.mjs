import test from 'node:test';
import assert from 'node:assert/strict';
import {createQueryCompiler} from './query_model.mjs';
const field=(name,kind,nativeType,operators)=>({name,kind,nativeType,operators});
const op=(id,native,min=1,max=1)=>({id,native,min,max});
const p=(field,operator,...values)=>({field,operator,values});
const all=(...children)=>({all:children});
const any=(...children)=>({any:children});
const event=field('event_type','string','string',[op('eq','==')]);
const score=field('score','number','number',[op('gte','>=')]);
const profile=(fields=[event],limits={branches:1,leaves:1})=>({build:'fixture-7.0.0',evidenceRevision:'fixture-only',fields,limits});
const compile=(compiler,expr)=>compiler.compile(expr,compiler.revision);
test('legacy one-leaf query compiles to exact existing source-backed condition form',()=>{
 const c=createQueryCompiler(profile());
 assert.deepEqual(compile(c,p('event_type','eq','dns')),{modifier:'or',conditions:[{modifier:'and',conditions:[{field:'event_type',type:'string',op:'==',value:['dns']}]}]});
});
test('compound OR/AND preserves all branches and predicates within capability limits',()=>{
 const c=createQueryCompiler(profile([event,score],{branches:4,leaves:4}));
 const expr=all(any(p('event_type','eq','dns'),p('event_type','eq','http')),p('score','gte',70));
 const result=compile(c,expr);
 assert.deepEqual(result.conditions.map(b=>b.conditions.map(l=>[l.field,l.op,l.value[0]])),[[['event_type','==','dns'],['score','>=',70]],[['event_type','==','http'],['score','>=',70]]]);
 assert.ok(Object.isFrozen(result.conditions[0].conditions[0].value));
});
test('unobserved field/operator/type, raw DSL and malformed trees are rejected',()=>{
 const c=createQueryCompiler(profile([event,score],{branches:4,leaves:4}));
 for(const expr of [p('unknown','eq','x'),p('event_type','regex','x'),p('score','gte','70'),p('event_type','eq',3),p('event_type','eq'),p('event_type','eq','x','y'),p('score','gte',Infinity),p('event_type','eq','bad\x00'),{script:'x'},all(),any(),{all:[p('event_type','eq','dns')],any:[]},{...p('event_type','eq','dns'),tenant:'other'}])assert.throws(()=>compile(c,expr));
});
test('unverified compound expansion and bounded DNF overflow are refused, never silently truncated',()=>{
 const c=createQueryCompiler(profile());assert.throws(()=>compile(c,any(p('event_type','eq','dns'),p('event_type','eq','http'))));
 const bounded=createQueryCompiler(profile([event],{branches:3,leaves:3}));
 assert.throws(()=>compile(bounded,all(any(p('event_type','eq','a'),p('event_type','eq','b')),any(p('event_type','eq','c'),p('event_type','eq','d')))));
 assert.throws(()=>compile(bounded,all(...Array.from({length:4},(_,i)=>p('event_type','eq',String(i))))));
 let deep=p('event_type','eq','dns');for(let i=0;i<20;i++)deep=all(deep);assert.throws(()=>compile(bounded,deep));
});
test('immutable capability snapshot and revision pinning; no implicit capability growth',()=>{
 const input=profile([structuredClone(event)]),c=createQueryCompiler(input);
 input.fields[0].operators[0].native='changed';input.fields.push(score);
 assert.equal(compile(c,p('event_type','eq','dns')).conditions[0].conditions[0].op,'==');
 assert.throws(()=>compile(c,p('score','gte',70)));assert.throws(()=>c.compile(p('event_type','eq','dns'),'stale'));
 assert.notEqual(createQueryCompiler({...profile(),evidenceRevision:'another'}).revision,c.revision);
});
test('duplicate capabilities and invalid operator declarations fail closed',()=>{
 for(const input of [profile([event,event]),profile([field('x','unknown','string',[op('eq','==')])]),profile([field('x','string','string',[op('eq','=='),op('eq','!=')])]),profile([field('x','string','string',[op('eq','==',2,1)])]),profile([event],{branches:0,leaves:1})])assert.throws(()=>createQueryCompiler(input));
});

test('readback compares complete native conditions independent of AND/OR ordering',()=>{
 const c=createQueryCompiler(profile([event,score],{branches:4,leaves:4}));
 const expr=all(any(p('event_type','eq','dns'),p('event_type','eq','http')),p('score','gte',70));
 const observed=structuredClone(compile(c,expr));
 observed.conditions.reverse();for(const branch of observed.conditions)branch.conditions.reverse();
 assert.deepEqual(c.verifyReadback(expr,observed,c.revision),{status:'match',revision:c.revision});
 observed.conditions[0].conditions.find(leaf=>leaf.field==='score').value=[71];
 assert.equal(c.verifyReadback(expr,observed,c.revision).status,'mismatch');
});
test('readback detects missing branches, missing predicates and changed operand values',()=>{
 const c=createQueryCompiler(profile([event,score],{branches:4,leaves:4}));
 const expr=all(any(p('event_type','eq','dns'),p('event_type','eq','http')),p('score','gte',70));
 for(const change of [x=>x.conditions.pop(),x=>x.conditions[0].conditions.pop(),x=>{x.conditions[0].conditions[0].value=['smtp'];}]){
  const observed=structuredClone(compile(c,expr));change(observed);
  assert.equal(c.verifyReadback(expr,observed,c.revision).status,'mismatch');
 }
});
test('readback unknown field/operator/type/shape is explicitly unverified',()=>{
 const c=createQueryCompiler(profile());const expr=p('event_type','eq','dns');
 for(const change of [x=>{x.conditions[0].conditions[0].field='unknown';},x=>{x.conditions[0].conditions[0].op='!=';},x=>{x.conditions[0].conditions[0].type='number';},x=>{x.conditions[0].conditions[0].value=[3];},x=>{x.conditions[0].extra=true;},x=>{x.conditions.push(structuredClone(x.conditions[0]));},x=>{x.modifier='and';}]){
  const observed=structuredClone(compile(c,expr));change(observed);
  assert.equal(c.verifyReadback(expr,observed,c.revision).status,'unverified');
 }
 assert.equal(c.verifyReadback(expr,null,c.revision).status,'unverified');
 assert.throws(()=>c.verifyReadback(expr,compile(c,expr),'stale'));
});
test('readback does not equate order-sensitive operand sequences or erase duplicates',()=>{
 const f=field('x','string','string',[op('range','between',2,2)]);
 const c=createQueryCompiler(profile([f],{branches:3,leaves:4}));const expr=p('x','range','a','z');
 const swapped=structuredClone(compile(c,expr));swapped.conditions[0].conditions[0].value.reverse();
 assert.equal(c.verifyReadback(expr,swapped,c.revision).status,'mismatch');
 const repeated=structuredClone(compile(c,expr));repeated.conditions[0].conditions.push(structuredClone(repeated.conditions[0].conditions[0]));
 assert.equal(c.verifyReadback(expr,repeated,c.revision).status,'mismatch');
});

test('native compound readback decodes and recompiles every branch with operand order intact',()=>{
 const c=createQueryCompiler(profile([event,score],{branches:4,leaves:8}));
 const original=compile(c,all(any(p('event_type','eq','dns'),p('event_type','eq','http')),p('score','gte',70)));
 const decoded=c.decode(original,c.revision);
 assert.ok(Object.isFrozen(decoded.any[0].all[0].values));
 assert.deepEqual(compile(c,decoded),original);
 const observed=structuredClone(original);observed.conditions[1].conditions[1].op='unknown';
 assert.equal(c.decode(observed,c.revision),null);
 assert.throws(()=>c.decode(original,'stale'));
 assert.equal(createQueryCompiler(profile()).decode(original,createQueryCompiler(profile()).revision),null);
});

test('production compound admission is closed; synthetic profile is separately revision-pinned',async()=>{
 const {compileCreationQuery,verifyCreationQuery,compileHistoricalQuery}=await import('./query_creation_profiles.mjs');
 const {readFileSync}=await import('node:fs');
 const [{revision,profile}]=JSON.parse(readFileSync(new URL('../reach-core/crates/reach-core/tests/support/query_creation_profiles.json',import.meta.url),'utf8'));
 const c=createQueryCompiler(profile);
 assert.equal(c.revision,revision);
 const expression=all(any(p('event_type','eq','dns'),p('event_type','eq','http')),p('score','gte',70));
 const params={name:'Compound fixture',expression,profile_revision:revision};
 assert.equal(compileCreationQuery(params,profile.build),null);
 assert.equal(verifyCreationQuery(params,profile.build,c.compile(expression,revision)),false);
 assert.equal(compileHistoricalQuery(c.compile(expression,revision),profile.build,revision),null);
 const {mkdtempSync,copyFileSync,rmSync}=await import('node:fs');
 const {tmpdir}=await import('node:os');
 const {join}=await import('node:path');
 const {pathToFileURL}=await import('node:url');
 const dir=mkdtempSync(join(tmpdir(),'reach-compound-profile-'));
 try{
  for(const file of ['query_model.mjs','query_creation_profiles.mjs'])copyFileSync(new URL('./'+file,import.meta.url),join(dir,file));
  copyFileSync(new URL('../reach-core/crates/reach-core/tests/support/query_creation_profiles.json',import.meta.url),join(dir,'query_creation_profiles.json'));
  const fixture=await import(pathToFileURL(join(dir,'query_creation_profiles.mjs')).href);
  const compiled=fixture.compileCreationQuery(params,profile.build);
  assert.deepEqual(compiled.conditions,c.compile(expression,revision));
  assert.deepEqual(fixture.compileHistoricalQuery(compiled.conditions,profile.build,revision),compiled);
  assert.equal(fixture.compileHistoricalQuery(compiled.conditions,'0'.repeat(64),revision),null);
  assert.equal(fixture.compileHistoricalQuery(compiled.conditions,profile.build,'0'.repeat(64)),null);
  const unsupported=structuredClone(compiled.conditions);
  unsupported.conditions[0].conditions[1].op='>';
  assert.equal(fixture.compileHistoricalQuery(unsupported,profile.build,revision),null);
  assert.equal(fixture.compileCreationQuery(params,'0'.repeat(64)),null);
  assert.equal(fixture.compileCreationQuery({...params,profile_revision:'0'.repeat(64)},profile.build),null);
  const observed=structuredClone(compiled.conditions);
  observed.conditions.reverse();for(const branch of observed.conditions)branch.conditions.reverse();
  assert.equal(fixture.verifyCreationQuery(params,profile.build,observed),true);
  observed.conditions[0].conditions.pop();
  assert.equal(fixture.verifyCreationQuery(params,profile.build,observed),false);
 }finally{rmSync(dir,{recursive:true,force:true});}
});

test('reviewed explicit case sensitivity is part of the profile revision and exact query readback',()=>{
 const f={...event,caseSensitive:false};
 const c=createQueryCompiler(profile([f],{branches:4,leaves:4})),expr=any(p('event_type','eq','DNS'),p('event_type','eq','HTTP'));
 const observed=structuredClone(compile(c,expr));
 assert.equal(observed.conditions[0].conditions[0].caseSensitive,false);
 assert.deepEqual(compile(c,c.decode(observed,c.revision)),observed);
 assert.notEqual(c.revision,createQueryCompiler(profile([event],{branches:4,leaves:4})).revision);
 assert.notEqual(c.revision,createQueryCompiler(profile([{...event,caseSensitive:true}],{branches:4,leaves:4})).revision);
 for(const change of [l=>delete l.caseSensitive,l=>l.caseSensitive=true,l=>l.caseSensitive='false']){
   const changed=structuredClone(observed);change(changed.conditions[0].conditions[0]);
   assert.equal(c.verifyReadback(expr,changed,c.revision).status,'unverified');
 }
 assert.throws(()=>createQueryCompiler(profile([{...score,caseSensitive:false}])));
 assert.throws(()=>compile(c,{...p('event_type','eq','DNS'),caseSensitive:true}));
});
