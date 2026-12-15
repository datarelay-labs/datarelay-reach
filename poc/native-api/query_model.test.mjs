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
